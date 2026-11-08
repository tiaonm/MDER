"""BE043-048 require the exact D58 native environment; no skip/mock substitute."""
import sys
import unittest
from dataclasses import replace
import engine_protocol.semantic_revision1 as ep
from .support_semantic_bridge import bootstrap,snippets
from security_engine.semantics.worker import run


class IntegrationBridgeTests(unittest.TestCase):
    def setUp(self):
        if sys.platform!='linux' or sys.version_info[:3]!=(3,12,16):
            raise RuntimeError('exact accepted D58 Linux/amd64 parser environment required')

    def good(self,*ids):
        f=bootstrap(snippets(*ids));o=run(f.inputs)
        self.assertIsNone(o.original_error);self.assertIsNotNone(o.bundle)
        self.assertFalse(o.commit_authorized);return f,o

    def test_be043_python_raw_to_verified_bundle(self):self.good('py02')
    def test_be044_javascript_raw_to_verified_bundle(self):self.good('js02')

    def test_be045_multi_file_current_refs(self):
        f,o=self.good('py01','py08','js01','js08')
        self.assertEqual({u.source_path for u in o.population.units if u.dimension=='files'},{e.path for e in f.inputs.source_entries})

    def test_be046_partial_and_failed_bundle_honest(self):
        f,o=self.good('py06','js06','py07')
        self.assertEqual(o.result['processing_state'],'partial')
        self.assertIsNone(next(d for d in o.coverage['dimensions'] if d['kind']=='functions')['known_total'])

    def test_be047_revoked_external_material_denied(self):
        f=bootstrap(snippets('py02'));f.contexts[0]=replace(f.contexts[0],trusted_grant_digests=frozenset())
        o=run(f.inputs);self.assertIsNotNone(o.original_error);self.assertIsNone(o.bundle)

    def test_be048_explicit_import_no_activation(self):
        from security_engine.semantics.bridge_versions import CACHE_ENABLED,PRODUCTION_ENABLED
        self.assertFalse(CACHE_ENABLED);self.assertFalse(PRODUCTION_ENABLED)
        f,o=self.good('py03');self.assertFalse(o.commit_authorized);self.assertIsNone(o.os_exit_observed)
