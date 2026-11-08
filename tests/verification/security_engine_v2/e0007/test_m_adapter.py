"""M应用交接的纯适配用例；这些记录不代表数据库或真实批准已经发生。"""
from copy import deepcopy
from dataclasses import replace
import unittest

from security_engine.experience.m_adapter import from_m_handoff
from security_engine.experience.types import digest_value
from security_engine.experience import propose, Intent
from .experience_support import fixture, NOW


def handoff():
    e, p, k = fixture()
    basis = {'workspace': e.workspace, 'project_id': 'development-project', 'snapshot_id': 'development-snapshot',
             'input_sha256': '1'*64, 'composition_sha256': '2'*64, 'rule_pack_sha256': '3'*64, 'model_pack_sha256': '4'*64}
    item = {'id': e.version, 'experience_id': e.experience_id, 'revision': 1, 'kind': e.kind,
        'title': '原创开发经验', 'explanation': '用于纯适配检查，不作真实授权证明。',
        'conditions': list(e.conditions), 'exceptions': list(e.exceptions),
        'references': [{'path': 'development.py', 'start_line': 10, 'end_line': 10, 'sha256': '5'*64}],
        'scope': {'languages': ['python'], 'composition_sha256': basis['composition_sha256'],
                  'model_pack_sha256': basis['model_pack_sha256']}, 'basis': basis, 'source_job': 'development-job',
        'source_result_sha256': e.source_result_sha256, 'finding_id': 'development-finding',
        'expires_at': e.expires_at.isoformat(), 'review_origin': 'operator', 'review_actor': 'development-reviewer',
        'review_note': '开发控制', 'review_statement': 'operator_opinion_not_independent_verdict',
        'comparison_id': None, 'payload_sha256': e.payload_sha256, 'content_origin': 'development_fixture',
        'use': 'review_hint_only_not_a_rule_or_verdict', 'confirmed_vulnerability': False,
        'rule_publication': False, 'lifecycle': {}}
    doc = {'schema': 'security-engine-experience-handoff/1', 'workspace': e.workspace,
        'snapshot_id': 'development-snapshot', 'task_id': 'development-task', 'basis': basis,
        'languages': ['python'], 'state': 'available', 'schema_ready': True, 'items': [item], 'excluded': [],
        'history_count': 1, 'current_count': 1, 'eligible_count': 1, 'model_calls': 0,
        'execution_enabled': False, 'dispatch_allowed': False, 'rule_publication': False,
        'confirmed_vulnerabilities': 0, 'notice': '开发资料，不是独立评价资料。', 'lifecycle_schema_ready': True}
    doc['handoff_sha256'] = digest_value(doc)
    p = replace(p, handoff_sha256=doc['handoff_sha256'], basis_sha256=digest_value(basis),
                allowed_mechanisms=('request-code-write',))
    return doc, p, k


def reseal(doc, permit):
    doc['handoff_sha256'] = digest_value({k: v for k, v in doc.items() if k != 'handoff_sha256'})
    return replace(permit, handoff_sha256=doc['handoff_sha256'])


class MAdapterTests(unittest.TestCase):
    def test_current_verified_M_view_to_typed_data(self):
        doc, p, k = handoff(); e = from_m_handoff(doc, 'dev-exp:1', p)
        d = propose(e, p, Intent('request-code-write', 'python'), k, now=NOW)
        self.assertEqual(d.decision, 'existing_recipe'); self.assertEqual(len(e.references), 3)

    def test_json_approved_tag_does_not_create_permit(self):
        doc, p, _ = handoff(); doc['approved'] = True
        with self.assertRaises(ValueError): from_m_handoff(doc, 'dev-exp:1', p)
        with self.assertRaises(ValueError): from_m_handoff(doc, 'dev-exp:1', {})

    def test_changed_view_digest_rejected(self):
        doc, p, _ = handoff(); doc['items'][0]['conditions'].append('new condition')
        with self.assertRaises(ValueError): from_m_handoff(doc, 'dev-exp:1', p)

    def test_wrong_original_payload_receipt_rejected(self):
        doc, p, _ = handoff(); doc['items'][0]['payload_sha256'] = '8'*64; p = reseal(doc, p)
        with self.assertRaises(ValueError): from_m_handoff(doc, 'dev-exp:1', p)

    def test_wrong_source_result_rejected(self):
        doc, p, _ = handoff(); doc['items'][0]['source_result_sha256'] = '8'*64; p = reseal(doc, p)
        with self.assertRaises(ValueError): from_m_handoff(doc, 'dev-exp:1', p)

    def test_other_workspace_rejected(self):
        doc, p, _ = handoff(); doc['workspace'] = 'elsewhere'; p = reseal(doc, p)
        with self.assertRaises(ValueError): from_m_handoff(doc, 'dev-exp:1', p)

    def test_changed_target_basis_rejected(self):
        doc, p, _ = handoff(); doc['basis']['snapshot_id'] = 'other'; p = reseal(doc, p)
        with self.assertRaises(ValueError): from_m_handoff(doc, 'dev-exp:1', p)

    def test_pending_view_not_available_experience(self):
        doc, p, _ = handoff(); doc['state'] = 'pending_analysis'; p = reseal(doc, p)
        with self.assertRaises(ValueError): from_m_handoff(doc, 'dev-exp:1', p)

    def test_duplicate_version_rejected(self):
        doc, p, _ = handoff(); doc['items'].append(deepcopy(doc['items'][0])); doc['eligible_count'] = 2; p = reseal(doc, p)
        with self.assertRaises(ValueError): from_m_handoff(doc, 'dev-exp:1', p)

    def test_unavailable_exact_version_not_latest_fallback(self):
        doc, p, _ = handoff()
        with self.assertRaises(ValueError): from_m_handoff(doc, 'dev-exp:0', p)

    def test_execution_flag_never_inherited(self):
        doc, p, _ = handoff(); doc['execution_enabled'] = True; p = reseal(doc, p)
        with self.assertRaises(ValueError): from_m_handoff(doc, 'dev-exp:1', p)

    def test_confirmation_flag_rejected(self):
        doc, p, _ = handoff(); doc['items'][0]['confirmed_vulnerability'] = True; p = reseal(doc, p)
        with self.assertRaises(ValueError): from_m_handoff(doc, 'dev-exp:1', p)

    def test_boolean_as_count_rejected(self):
        doc, p, _ = handoff(); doc['model_calls'] = False; p = reseal(doc, p)
        with self.assertRaises(ValueError): from_m_handoff(doc, 'dev-exp:1', p)

    def test_unknown_M_application_field_is_explicit_change(self):
        doc, p, _ = handoff(); doc['new_semantic_authority'] = True; p = reseal(doc, p)
        with self.assertRaises(ValueError): from_m_handoff(doc, 'dev-exp:1', p)

    def test_deep_or_cyclic_json_cannot_enter_hashing(self):
        doc, p, _ = handoff(); doc['items'].append(doc)
        with self.assertRaises(ValueError): from_m_handoff(doc, 'dev-exp:1', p)

    def test_reference_identity_preserves_exact_body_digest(self):
        doc, p, _ = handoff(); e = from_m_handoff(doc, 'dev-exp:1', p)
        self.assertEqual(e.references[2].sha256, digest_value(doc['items'][0]['references'][0]))
        self.assertEqual(e.references[1].sha256, digest_value(doc['items'][0]['basis']))

    def test_missing_item_field_has_contract_error(self):
        doc, p, _ = handoff(); del doc['items'][0]['source_job']; p = reseal(doc, p)
        with self.assertRaises(ValueError): from_m_handoff(doc, 'dev-exp:1', p)

    def test_nonobject_or_different_item_basis_rejected(self):
        for value in ([], {'workspace': 'elsewhere'}):
            doc, p, _ = handoff(); doc['items'][0]['basis'] = value; p = reseal(doc, p)
            with self.assertRaises(ValueError): from_m_handoff(doc, 'dev-exp:1', p)

    def test_source_and_target_snapshots_need_not_be_same(self):
        doc, p, _ = handoff(); source = deepcopy(doc['items'][0]['basis'])
        source['snapshot_id'] = 'original-source-snapshot'; source['project_id'] = 'original-project'
        doc['items'][0]['basis'] = source; p = reseal(doc, p)
        e = from_m_handoff(doc, 'dev-exp:1', p)
        self.assertEqual(e.basis_sha256, p.basis_sha256)
        self.assertEqual(e.references[1].sha256, digest_value(source))

    def test_scope_model_version_cannot_be_fuzzy(self):
        doc, p, _ = handoff(); doc['items'][0]['scope']['model_pack_sha256'] = '8'*64; p = reseal(doc, p)
        with self.assertRaises(ValueError): from_m_handoff(doc, 'dev-exp:1', p)

    def test_languages_are_target_scope_intersection(self):
        doc, p, _ = handoff(); doc['items'][0]['scope']['languages'] = ['python', 'javascript']; p = reseal(doc, p)
        self.assertEqual(from_m_handoff(doc, 'dev-exp:1', p).languages, ('python',))

    def test_code_write_M_view_not_expanded_to_sql_by_caller_intent(self):
        doc, p, k = handoff(); e = from_m_handoff(doc, 'dev-exp:1', p)
        d = propose(e, p, Intent('sql-query-structure', 'python'), k, now=NOW)
        self.assertEqual(d.decision, 'manual_implementation')
