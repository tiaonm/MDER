"""BE019-024: actual private projection and public closure, no target execution."""
import unittest
from dataclasses import replace
import engine_protocol.semantic_revision1 as ep
from security_engine.semantics.artifacts import acyclic_parents
from .support_semantic_bridge import projected,literal
from .support_semantic_bridge_continuation import recursive_projection
from verification.semantic_revision1.support import external_case,check


class ArtifactBridgeTests(unittest.TestCase):
    def test_be019_typed_projection_and_public_remap(self):
        *_,bundle=projected()
        self.assertGreater(len(bundle.records),0)
        self.assertTrue(all(type(r) is ep.SemanticRecord for r in bundle.records))
        for r in bundle.records:
            self.assertEqual(r['id'],ep.canonical_record_id(r.as_dict()['identity_seed']))
        self.assertTrue(any(r.schema_id=='se.semantic_operation_record/1' for r in bundle.records))

    def test_be020_page_limit_and_duplicate_ids(self):
        *_,b=projected();one=next(r for r in b.records if r.schema_id=='se.semantic_operation_record/1')
        with self.assertRaises(ep.SemanticProtocolError):ep.encode_page((one,one))
        with self.assertRaises(ep.SemanticProtocolError):ep.encode_page((one,),max_bytes=1)
        for ref,raw in b.artifacts:ep.verify_ref_bytes(ref,raw)

    def test_be021_cross_factset_full_closure(self):
        m,a,rows=external_case()
        self.assertEqual(len(rows),2)
        self.assertEqual(check(a),())
        a['external_records']=(replace(m,members=m.members[:-1]),)
        with self.assertRaises(ep.SemanticProtocolError):check(a)

    def test_be022_evidence_cycle_not_control_loop(self):
        _,a,_=external_case(('unit','cfg_block','control_edge'));self.assertEqual(check(a),())
        parents,gaps=acyclic_parents({'a':('b',),'b':('a',)})
        self.assertEqual(gaps,frozenset(('a','b')))
        self.assertTrue(all(not p for p in parents.values()))

    def test_be023_missing_summary_transition_is_gap(self):
        b=recursive_projection()
        losses=[r.as_dict() for r in b.records if r.schema_id=='se.semantic_precision_loss_record/1']
        self.assertTrue(any(r['reason']=='missing_summary_transition' for r in losses))
        for r in b.records:
            if r.schema_id=='se.semantic_witness_path_record/1' and r['gap_refs']:
                self.assertFalse(r['complete_source_support'])

    def test_be024_acyclic_hash_chain_and_root_bytes(self):
        *_,b=projected()
        self.assertEqual(b.header['directory_ref']['object']['sha256'],b.directory.sha256)
        self.assertFalse(any(m['artifact_schema'] in ('se.semantic_factset_header/1','se.semantic_directory_index/1') for m in b.directory['members']))
        for ref,raw in b.artifacts:
            ep.verify_ref_bytes(ref,raw)
            with self.assertRaises(ep.SemanticProtocolError):ep.verify_ref_bytes(ref,raw+b' ')
