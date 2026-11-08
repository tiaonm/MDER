"""Fixed positive/negative oracles; original legacy failure is a differential control."""
import copy
import unittest
from dataclasses import replace
import engine_protocol.semantic as old
from .support import *


class ClosureRevisionTests(unittest.TestCase):
    def rejects(self, args, code=None):
        with self.assertRaises(ep.SemanticProtocolError) as caught: check(args)
        if code is not None: self.assertEqual(caught.exception.code.value,code)

    def test_c001_original_local_ref_old_fails_new_passes(self):
        m,a,_=external_case(); before=(m.header_bytes,m.directory_bytes,m.members)
        with self.assertRaises(old.SemanticProtocolError) as caught:
            old.validate_evidence_closure((),**a)
        self.assertEqual(caught.exception.code.value,"B2_PROVENANCE_UNCLOSED")
        self.assertEqual(check(a),())
        self.assertEqual((m.header_bytes,m.directory_bytes,m.members),before)

    def test_c002_external_derived_premise_keeps_root(self):
        def change(rows):
            unit,op=rows
            op["origin"]=wire("se.semantic_origin/1",kind="derived",value={
                "algorithm_ref":content(),"premise_refs":[local(unit["id"],"unit",unit["factset_id"])]})
        _,a,_=external_case(mutate=change)
        a["grants"],a["context"]=grant_context([*a["grants"][0]["allowed_refs"],content()],binding=a["context"].current_binding)
        self.assertEqual(check(a),())

    def test_c003_control_cycle_is_not_evidence_cycle(self):
        _,a,_=external_case(("unit","cfg_block","control_edge"));self.assertEqual(check(a),())

    def test_c004_missing_original_member_rejected(self):
        m,a,_=external_case();a["external_records"]=(replace(m,members=m.members[:-1]),)
        self.rejects(a,"B2_ARTIFACT_INTEGRITY")

    def test_c005_missing_current_commit_rejected(self):
        _,a,_=external_case();a["context"]=replace(a["context"],committed_artifact_digests=frozenset())
        self.rejects(a,"B2_ARTIFACT_UNCOMMITTED")

    def test_c006_withdrawn_grant_rejected(self):
        _,a,_=external_case();a["context"]=replace(a["context"],trusted_grant_digests=frozenset())
        self.rejects(a,"B2_REFERENCE_UNAUTHORIZED")

    def test_c007_expired_grant_rejected(self):
        _,a,_=external_case();a["context"]=replace(a["context"],now_utc="2026-11-03T00:00:00.000Z")
        self.rejects(a,"B2_REFERENCE_UNAUTHORIZED")

    def test_c008_cross_project_rejected(self):
        _,a,_=external_case();b=dict(a["context"].current_binding);b["project_id"]="project.other"
        a["context"]=replace(a["context"],current_binding=b);self.rejects(a,"B2_SCOPE_MISMATCH")

    def test_c009_wrong_header_bytes_rejected(self):
        m,a,_=external_case();a["external_records"]=(replace(m,header_bytes=m.header_bytes+b" "),)
        self.rejects(a,"B2_ARTIFACT_INTEGRITY")

    def test_c010_local_cross_factset_rejected(self):
        def change(rows):rows[1]["unit_ref"]["target"]["factset_id"]="semantic.other"
        _,a,_=external_case(mutate=change);self.rejects(a)

    def test_c011_proof_self_support_rejected(self):
        def change(rows):
            op=rows[1];op["premise_refs"]=[local(op["id"],"operation",op["factset_id"])]
        _,a,_=external_case(mutate=change);self.rejects(a,"B2_PROVENANCE_UNCLOSED")

    def test_c012_ambiguous_exact_root_rejected(self):
        m,a,_=external_case();other=copy.deepcopy(m.header_ref);other["object"]["producer"]["id"]="producer.other"
        m2=replace(m,header_ref=other)
        refs=[*a["grants"][0]["allowed_refs"],other]
        a["grants"],a["context"]=grant_context(refs,binding=a["context"].current_binding)
        a["external_records"]=(m,m2);self.rejects(a,"B2_PROVENANCE_UNCLOSED")

    def test_c013_current_record_kind_restriction_retained(self):
        _,a,_=external_case(('unit','cfg_block','control_edge'));g=copy.deepcopy(a["grants"][0]);g["allowed_record_kinds"]=["unit"]
        a["grants"]=(g,);a["context"]=replace(a["context"],trusted_grant_digests=frozenset((dh(g),)))
        self.rejects(a,"B2_REFERENCE_UNAUTHORIZED")

    def test_c014_local_current_factset_unchanged(self):
        rows=(fact("unit"),fact("operation"));args=evidence_args(rows)
        self.assertEqual(ep.validate_evidence_closure(rows,**args),old.validate_evidence_closure(rows,**args))

    def test_c015_wire_and_class_identity_unchanged(self):
        self.assertIs(ep.SemanticRecord,old.SemanticRecord)
        self.assertIs(ep.ExternalFactsetMaterial,old.ExternalFactsetMaterial)
        self.assertEqual(ep.PROTOCOL_VERSION,old.PROTOCOL_VERSION)
        self.assertEqual(ep.schema_document("se.semantic_record_ref/1"),old.schema_document("se.semantic_record_ref/1"))
        self.assertEqual((ep.COMPONENT_VERSION,ep.BASELINE_ID),("0.1.1-rc1","B2-D75/1"))

    def test_c016_corrupt_source_bytes_rejected(self):
        _,a,_=external_case();entry=a["source_entries"][0]
        a["source_entries"]=(replace(entry,raw_bytes=b"wrong original"),)
        self.rejects(a,"B2_ARTIFACT_INTEGRITY")
