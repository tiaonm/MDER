"""获准经验→三类受限草稿的开发正负例，不执行经验内容。"""
from dataclasses import replace
from datetime import datetime, timedelta
import json
import unittest

from security_engine.experience import *
from .experience_support import fixture, NOW


class ExperienceDraftTests(unittest.TestCase):
    def proposal(self, intent=None, **changes):
        e, p, k = fixture()
        return propose(replace(e, **changes), p, intent, k, now=NOW)

    def test_existing_recipe_is_only_a_proposal(self):
        d = self.proposal(Intent('request-code-write', 'python', ('plain_buffer',)))
        self.assertEqual(d.decision, 'existing_recipe')
        self.assertFalse(d.executable); self.assertFalse(d.production_admission)

    def test_known_risk_mechanism_existing_model_route(self):
        self.assertEqual(self.proposal(Intent('sql-query-structure', 'python')).decision, 'existing_recipe')

    def test_new_model_not_generated_python(self):
        d = self.proposal(Intent('sql-query-structure', 'python', targets=('vendor.Cursor.execute',)))
        self.assertEqual(d.decision, 'new_model')
        model = json.loads(d.proposal_json)['proposal']['model']
        self.assertEqual((model['role'], model['rule'], model['targets']), ('sink', 'native.sql', ['vendor.Cursor.execute']))
        self.assertFalse(d.executable)

    def test_unknown_mechanism_requires_human_implementation(self):
        self.assertEqual(self.proposal(Intent('tenant-business-authority', 'python')).decision, 'manual_implementation')

    def test_missing_mechanism_not_guessed_from_text(self):
        self.assertEqual(self.proposal().decision, 'manual_implementation')

    def test_approved_experience_without_mapping_is_manual(self):
        e, p, k = fixture(); p = replace(p, allowed_mechanisms=(), mapping_references=())
        d = propose(e, p, Intent('sql-query-structure', 'python'), k, now=NOW)
        self.assertEqual((d.decision, d.reason), ('manual_implementation', 'source_mechanism_mapping_not_approved'))

    def test_code_write_mapping_does_not_grant_sql_or_process(self):
        e, p, k = fixture(); p = replace(p, allowed_mechanisms=('request-code-write',))
        for mechanism in ('sql-query-structure', 'shell-command-text', 'outbound-destination'):
            d = propose(e, p, Intent(mechanism, 'python'), k, now=NOW)
            self.assertEqual(d.decision, 'manual_implementation')

    def test_mapping_requires_evidence(self):
        e, p, k = fixture()
        with self.assertRaises(ValueError): propose(e, replace(p, mapping_references=()), None, k, now=NOW)

    def test_mapping_change_creates_new_draft_identity(self):
        e, p, k = fixture(); intent = Intent('request-code-write', 'python')
        a = propose(e, p, intent, k, now=NOW)
        b = propose(e, replace(p, mapping_references=(EvidenceRef('new-mapping-review', '7'*64),)), intent, k, now=NOW)
        self.assertNotEqual(a.identity, b.identity)

    def test_unexpressible_normal_exception_is_not_dropped(self):
        d = self.proposal(Intent('outbound-destination', 'python', ('runtime_dns_policy',)))
        self.assertEqual(d.decision, 'manual_implementation')
        self.assertEqual(d.reason, 'normal_exception_not_expressible')

    def test_false_positive_does_not_install_sanitizer(self):
        self.assertEqual(self.proposal(Intent('sql-query-structure', 'python'), kind='false_positive').decision, 'manual_implementation')

    def test_unsupported_language_cell_requires_manual(self):
        e, p, k = fixture(); e = replace(e, languages=('javascript',))
        d = propose(e, p, Intent('request-code-write', 'javascript'), k, now=NOW)
        self.assertEqual(d.decision, 'manual_implementation')

    def test_intent_outside_reviewed_language_rejected(self):
        with self.assertRaises(ValueError): self.proposal(Intent('sql-query-structure', 'javascript'))

    def test_new_api_target_cannot_be_executable_expression(self):
        with self.assertRaises(ValueError): self.proposal(Intent('sql-query-structure', 'python', targets=('module.target()',)))

    def test_dynamic_import_target_rejected(self):
        with self.assertRaises(ValueError): self.proposal(Intent('sql-query-structure', 'python', targets=('__import__.target',)))

    def test_duplicate_target_rejected(self):
        with self.assertRaises(ValueError): self.proposal(Intent('sql-query-structure', 'python', targets=('a.query', 'a.query')))

    def test_too_long_target_not_unusable_catalogue(self):
        with self.assertRaises(ValueError): self.proposal(Intent('sql-query-structure', 'python', targets=('a.'+'b'*201,)))

    def test_source_and_exceptions_preserved(self):
        e, p, k = fixture(); d = propose(e, p, Intent('outbound-destination', 'python'), k, now=NOW)
        self.assertEqual((d.conditions, d.exceptions, d.references), (e.conditions, e.exceptions, e.references))
        self.assertEqual(json.loads(d.proposal_json)['source_result_sha256'], e.source_result_sha256)

    def test_exact_inputs_are_deterministic(self):
        self.assertEqual(self.proposal(Intent('outbound-destination', 'python')), self.proposal(Intent('outbound-destination', 'python')))

    def test_kernel_change_creates_new_identity(self):
        e, p, k = fixture()
        a = propose(e, p, Intent('outbound-destination', 'python'), k, now=NOW)
        b = propose(e, p, Intent('outbound-destination', 'python'), replace(k, implementation_sha256='8'*64), now=NOW)
        self.assertNotEqual(a.identity, b.identity)

    def test_unapproved_permit_cannot_use_approved_label(self):
        e, p, k = fixture()
        with self.assertRaises(ValueError): propose(e, replace(p, current_state='approved'), Intent('outbound-destination', 'python'), k, now=NOW)

    def test_expired_experience_rejected(self):
        with self.assertRaises(ValueError): self.proposal(Intent('outbound-destination', 'python'), expires_at=NOW)

    def test_stale_source_check_rejected(self):
        e, p, k = fixture()
        with self.assertRaises(ValueError): propose(e, p, Intent('outbound-destination', 'python'), k, now=NOW+timedelta(minutes=6))

    def test_long_permit_not_permanent_approval(self):
        e, p, k = fixture()
        with self.assertRaises(ValueError): propose(e, replace(p, valid_until=NOW+timedelta(days=1)), None, k, now=NOW)

    def test_naive_clock_rejected(self):
        e, p, k = fixture()
        with self.assertRaises(ValueError): propose(e, p, None, k, now=NOW.replace(tzinfo=None))

    def test_workspace_change_rejected(self):
        with self.assertRaises(ValueError): self.proposal(None, workspace='another-workspace')

    def test_source_digest_change_rejected(self):
        with self.assertRaises(ValueError): self.proposal(None, source_result_sha256='7'*64)

    def test_payload_digest_change_rejected(self):
        with self.assertRaises(ValueError): self.proposal(None, payload_sha256='7'*64)

    def test_current_basis_change_rejected(self):
        with self.assertRaises(ValueError): self.proposal(None, basis_sha256='7'*64)

    def test_revision_boolean_rejected(self):
        with self.assertRaises(ValueError): self.proposal(None, revision=True)

    def test_reference_sha_required(self):
        with self.assertRaises(ValueError): self.proposal(None, references=(EvidenceRef('x', 'not-sha'),))

    def test_missing_provenance_rejected(self):
        with self.assertRaises(ValueError): self.proposal(None, references=())

    def test_unrecognized_kernel_rejected(self):
        e, p, k = fixture()
        with self.assertRaises(ValueError): propose(e, p, None, replace(k, version='old'), now=NOW)

    def test_new_model_passes_existing_catalogue_structure(self):
        from security_engine.development.catalogue import documents
        from security_engine.rules.catalog import Catalogue
        d = self.proposal(Intent('outbound-destination', 'python', targets=('vendor.client.send',)))
        r, m = documents(); m['models'].append(json.loads(d.proposal_json)['proposal']['model'])
        self.assertIsNotNone(Catalogue.parse(r, m).resolve('python', 'vendor.client.send'))
