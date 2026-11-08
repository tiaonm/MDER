# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Stage 6 bounded formulas, evidence and immutable assessment contracts."""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import unittest

from product_console.security import contracts as c
from product_console.security import calibration_datasets as datasets
from product_console.security.calibrations import compare, metrics, error_paths
from product_console.security.calibrations import Calibrations
from product_console.security.explanations import explain
from product_console.security.reviews import Reviews, review_text
from product_console.store import StoreError
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]


def counts(tp=0, fp=0, fn=0, tn=0, unknown=0):
    return dict(TP=tp, FP=fp, FN=fn, TN=tn, unassessable=unknown)


def row(code="R", path="sample.py", line=5):
    return {"id": "fo-" + "a" * 64, "task_id": "st-" + "b" * 32, "code": code,
            "source": {"path": path, "sha256": "c" * 64, "bytes": 20}, "start": {"line": line}, "end": {"line": line},
            "result_ref": {"sha256": "d" * 64}, "raw_ref": {"pointer": "/results/0"},
            "component": {"name": "django", "version": "4.1.7", "ecosystem": "PyPI"},
            "original": {"aliases": ["CVE-2023-36053"]}}


def sample_dataset(expected=True, engine="semgrep-ce"):
    case = {"id": "case", "stratum": "one", "path": "sample.py", "start_line": 5, "end_line": 5,
            "rule_ids": ["R"], "expected": expected, "package": {"name": "django", "version": "4.1.7", "ecosystem": "PyPI"},
            "advisory_ids": ["CVE-2023-36053"]}
    return {"engine": engine, "cases": [case], "strata": [{"id": "one", "name": "one"}]}


class MetricCases(unittest.TestCase):
    def test_formulas(self):
        value = metrics(counts(3, 1, 2, 4))
        self.assertEqual(value["precision"], .75)
        self.assertEqual(value["recall"], .6)
        self.assertEqual(value["accuracy"], .7)
        self.assertEqual(value["false_positive_rate"], .2)
        self.assertEqual(value["false_discovery_rate"], .25)
        self.assertEqual(value["false_negative_rate"], .4)
        self.assertAlmostEqual(value["f1"], 2/3)

    def test_no_denominator_is_unknown(self):
        value = metrics(counts())
        self.assertTrue(all(value[key] is None for key in ("precision", "recall", "accuracy", "f1", "coverage")))

    def test_unknown_not_counted_as_negative(self):
        value = metrics(counts(1, unknown=3))
        self.assertEqual((value["coverage"], value["accuracy"]), (.25, 1))
        self.assertEqual(value["evaluated_units"], 1)

    def test_imbalanced_accuracy_does_not_hide_zero_recall(self):
        value = metrics(counts(fn=1, tn=99))
        self.assertEqual(value["accuracy"], .99)
        self.assertEqual(value["recall"], 0)
        self.assertIsNone(value["precision"])


class ComparisonCases(unittest.TestCase):
    def evaluate(self, dataset=None, observations=None, run=None, selected=True):
        return compare(dataset or sample_dataset(), {"specification": {"inputs": [{"path": "sample.py"}] if selected else []}},
                       run or {"tool_errors": [], "unscanned_files": []}, observations or [])

    def test_tp(self):
        self.assertEqual(self.evaluate(observations=[row()])["cases"][0]["classification"], "TP")

    def test_fp(self):
        self.assertEqual(self.evaluate(sample_dataset(False), [row()])["cases"][0]["classification"], "FP")

    def test_fn(self):
        self.assertEqual(self.evaluate()["cases"][0]["classification"], "FN")

    def test_tn(self):
        self.assertEqual(self.evaluate(sample_dataset(False))["cases"][0]["classification"], "TN")

    def test_rule_and_position_are_exact(self):
        value = self.evaluate(observations=[row("other"), row(line=20)])
        self.assertEqual(value["cases"][0]["classification"], "FN")
        self.assertEqual(len(value["extra_unlabelled_observations"]), 2)

    def test_unselected_is_coverage_gap(self):
        self.assertEqual(self.evaluate(selected=False)["cases"][0]["classification"], "unassessable")

    def test_unscanned_is_not_fn(self):
        self.assertEqual(self.evaluate(run={"unscanned_files": ["sample.py"]})["cases"][0]["classification"], "unassessable")

    def test_partial_parsing_tagged_span_is_gap(self):
        errors = [{"type": ["PartialParsing", [{"path": "/src/sample.py"}]]}]
        self.assertEqual(self.evaluate(run={"tool_errors": errors})["cases"][0]["classification"], "unassessable")

    def test_unknown_error_scope_is_not_tn(self):
        self.assertEqual(self.evaluate(sample_dataset(False), run={"tool_errors": [{"message": "unknown"}]})["cases"][0]["classification"], "unassessable")

    def test_skipped_rules_do_not_make_false_negatives(self):
        self.assertEqual(self.evaluate(run={"skipped_rules": ["R"]})["cases"][0]["classification"], "unassessable")

    def test_strata_not_collapsed(self):
        dataset = sample_dataset()
        dataset["cases"].append({**deepcopy(dataset["cases"][0]), "id": "second", "stratum": "two"})
        dataset["strata"].append({"id": "two", "name": "independent"})
        value = self.evaluate(dataset, [row()])
        self.assertEqual(len(value["groups"]), 2)
        self.assertIsNone(value["overall_accuracy"])

    def test_sca_requires_actual_component(self):
        value = self.evaluate(sample_dataset(engine="osv-scanner"), [row()])
        self.assertEqual(value["cases"][0]["classification"], "unassessable")

    def test_sca_alias_matches_only_declared_advisory(self):
        package = {**row()["component"], "source": {"path": "sample.py"}}
        value = self.evaluate(sample_dataset(engine="osv-scanner"), [row("PYSEC")], run={"packages": [package]})
        self.assertEqual(value["cases"][0]["classification"], "TP")
        other = row("OTHER");other["original"]["aliases"] = []
        value = self.evaluate(sample_dataset(engine="osv-scanner"), [other], run={"packages": [package]})
        self.assertEqual(value["cases"][0]["classification"], "FN")

    def test_compare_does_not_mutate_inputs(self):
        dataset = sample_dataset();obs=[row()];before=deepcopy((dataset,obs))
        self.evaluate(dataset,obs)
        self.assertEqual(before,(dataset,obs))


class DatasetCases(unittest.TestCase):
    def test_pinned_sast_has_16_models_and_12_upstream_labels(self):
        value = datasets.load(ROOT, "sast-baseline-v1")
        self.assertEqual(len(value["cases"]),28)
        self.assertEqual(sum(row["expected_source"]["kind"]=="upstream-csv" for row in value["cases"]),12)
        self.assertEqual(value["selection"]["commit"], "f1291485808b66e20ddb6b01b10dc71b3df8c8ba")

    def test_pinned_sca_is_only_one_advisory(self):
        value=datasets.load(ROOT,"sca-django-cve-2023-36053")
        self.assertEqual([case["expected"] for case in value["cases"]],[True,False])
        self.assertTrue(all(case["advisory_ids"]==["CVE-2023-36053"] for case in value["cases"]))

    def test_unknown_dataset_not_accepted(self):
        with self.assertRaises(StoreError):datasets.load(ROOT,"unregistered")

    def test_v3_purpose_in_selection_digest(self):
        value=datasets.load(ROOT,"sca-django-cve-2023-36053")
        body={"schema":"security-upload-request/v3","name":"calibration","version_label":"1", "policy_version":"security-intake-policy/v2",
              "files":value["source_files"],"excluded":[],"calibration":{"dataset_id":value["id"],"dataset_sha256":value["sha256"]}}
        first=c.manifest(body)
        second=c.manifest({**body,"calibration":{"dataset_id":value["id"],"dataset_sha256":"0"*64}})
        self.assertNotEqual(first["selection_sha256"],second["selection_sha256"])
        ordinary={key:item for key,item in body.items() if key!="calibration"};ordinary["schema"]="security-upload-request/v2"
        self.assertNotIn("calibration",c.manifest(ordinary))

    def test_v3_missing_policy_or_binding_is_rejected(self):
        with self.assertRaises(StoreError):c.selection_scope({"schema":"security-source-snapshot/v3","files":[],"excluded":[]})


class MemoryRepository:
    def __init__(self):self.rows=[]
    def ready(self):return True
    def list(self,kind,db=None):return deepcopy(self.rows)
    def lock(self,db,identity):pass
    def insert(self,db,kind,value):self.rows.append(deepcopy(value))


class MemoryStore:
    workspace="e"*64
    actor="unit-operator"
    def __init__(self):self.commands={}
    def command(self,key,action,payload,operation):
        if key in self.commands:
            old,response=self.commands[key]
            if old!=payload:raise StoreError("IDEMPOTENCY_CONFLICT","changed",409)
            return deepcopy(response)
        value=operation(None);self.commands[key]=(deepcopy(payload),deepcopy(value));return value


class ReviewCases(unittest.TestCase):
    def setUp(self):
        self.occ={**row(),"engine":"semgrep-ce","classification":"candidate_only","original_classification":"candidate_only",
                  "basis":{"adapter_version":None},"analysis_state":"selected_sources_parsed","gaps":["unknown deployment"],
                  "original_details":{"model":"original model","limitation":"original limit"},"source_evidence":{"available":True}}
        self.detail={"snapshot":{"source_sha256":"1"*64,"selection_sha256":"2"*64,"calibration":{"dataset_id":"unit"}},"occurrences":[self.occ]}
        self.store=MemoryStore();self.fake=SimpleNamespace(manager=SimpleNamespace(store=self.store),detail=lambda *args:deepcopy(self.detail))
        self.service=Reviews(self.fake);self.service.repository=MemoryRepository()
        self.payload={"schema":"security-review-request/v1","occurrence_id":self.occ["id"],"expected_result_sha256":"d"*64,
                      "expected_previous_id":None,"decision":"needs_context","reason":"context incomplete","evidence_note":"original source reviewed","origin":"automated_acceptance"}

    def test_append_only_and_no_promotion(self):
        first=self.service.append("snapshot","issue",self.payload,"key-one")
        second=self.service.append("snapshot","issue",{**self.payload,"expected_previous_id":first["id"],"decision":"false_positive"},"key-two")
        self.assertEqual([item["revision"] for item in self.service.repository.rows],[1,2])
        self.assertEqual(second["previous_id"],first["id"])
        self.assertEqual(self.occ["classification"],"candidate_only")

    def test_stale_revision_rejected(self):
        self.service.append("snapshot","issue",self.payload,"key-one")
        with self.assertRaises(StoreError):self.service.append("snapshot","issue",self.payload,"key-two")
        self.assertEqual(len(self.service.repository.rows),1)

    def test_replay_does_not_duplicate(self):
        first=self.service.append("snapshot","issue",self.payload,"key-one")
        self.assertEqual(first,self.service.append("snapshot","issue",self.payload,"key-one"))
        self.assertEqual(len(self.service.repository.rows),1)

    def test_changed_source_blocks_review(self):
        self.detail["occurrences"][0]["source_evidence"]["available"]=False
        with self.assertRaises(StoreError):self.service.append("snapshot","issue",self.payload,"key-one")
        self.assertEqual(self.service.repository.rows,[])

    def test_wrong_result_blocks_review(self):
        with self.assertRaises(StoreError):self.service.append("snapshot","issue",{**self.payload,"expected_result_sha256":"0"*64},"key-one")

    def test_automated_opinion_cannot_pollute_actual_project(self):
        self.detail["snapshot"].pop("calibration")
        with self.assertRaises(StoreError):self.service.append("snapshot","issue",self.payload,"key-one")

    def test_cross_occurrence_does_not_inherit(self):
        first=self.service.append("snapshot","issue",self.payload,"key-one")
        self.detail["occurrences"][0]["id"]="fo-"+"f"*64
        second=self.service.append("snapshot","issue",{**self.payload,"occurrence_id":"fo-"+"f"*64},"key-two")
        self.assertEqual(second["revision"],1)
        self.assertIsNone(second["previous_id"])

    def test_decision_types_fail_safely(self):
        for value in ({},[],None,"confirmed_vulnerability"):
            with self.subTest(value=value),self.assertRaises(StoreError):
                self.service.append("snapshot","issue",{**self.payload,"decision":value},"key-one")

    def test_explanation_preserves_unknown_and_has_no_write_authority(self):
        self.occ["code"]="PY.CRYPTO.WEAK-001"
        value=explain(self.occ)
        self.assertFalse(value["review_write_authority"])
        self.assertIsNone(value["basis"]["adapter_version"])
        self.assertEqual(value["classification"],"candidate_only")
        self.assertEqual(value["gaps"],["unknown deployment"])

    def test_multiline_notes_are_valid_but_controls_rejected(self):
        self.assertEqual(review_text("line1\nline2","note"),"line1\nline2")
        with self.assertRaises(StoreError):review_text("bad\x00text","note")


class MissingObservationEvidenceCases(unittest.TestCase):
    def setUp(self):
        from verification.test_d27_findings import FakeProjects
        self.projects=FakeProjects()
        self.report={"id":"ev-"+"a"*32,"dataset_id":"sast-baseline-v1","snapshot_id":"ss-"+"1"*32,
                     "source_sha256":self.projects.snapshot["source_sha256"],"selection_sha256":self.projects.snapshot["selection_sha256"],
                     "cases":[{"classification":"FN","case":{"id":"missing","path":"settings.py","start_line":1,"end_line":1}}]}
        self.service=Calibrations.__new__(Calibrations)
        self.service.projects=self.projects
        self.service.repository=MemoryRepository();self.service.repository.rows=[self.report]

    def test_false_negative_has_source_without_finding(self):
        value=self.service.case_detail(self.report["id"],"missing")
        self.assertTrue(value["source"]["available"])
        self.assertEqual(value["source"]["text"],"DEBUG = True")
        raw,name=self.service.case_download(self.report["id"],"missing")
        self.assertEqual(c.digest(raw),value["source"]["sha256"])
        self.assertTrue(name.isascii())

    def test_changed_bytes_are_not_substituted(self):
        self.projects.content["settings.py"]=b"changed\n"
        with self.assertRaises(StoreError):self.service.case_detail(self.report["id"],"missing")

    def test_report_source_binding_cannot_move(self):
        self.service.repository.rows[0]["source_sha256"]="0"*64
        with self.assertRaises(StoreError):self.service.case_detail(self.report["id"],"missing")

    def test_unknown_report_does_not_read_any_path(self):
        with self.assertRaises(StoreError):self.service.case_download("ev-"+"b"*32,"missing")

    def test_old_evaluation_remains_when_current_dataset_is_unavailable(self):
        self.service.projects=SimpleNamespace(list=lambda:[])
        self.service.manager=SimpleNamespace(root=ROOT,list=lambda:[])
        with patch('product_console.security.calibrations.datasets.load',side_effect=StoreError('MISSING','missing',409)):
            value=self.service.catalog()
        first=next(item for item in value["items"] if item["id"]=="sast-baseline-v1")
        self.assertFalse(first["available"])
        self.assertEqual(first["evaluations"],[self.report])


if __name__=="__main__":unittest.main()
