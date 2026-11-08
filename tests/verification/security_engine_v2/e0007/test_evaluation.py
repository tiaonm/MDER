"""只评价明确预期/实际观察；开发资料不冒充独立泛化。"""
from dataclasses import replace
from datetime import timedelta
import unittest
from security_engine.experience import *
from .experience_support import fixture, NOW


class EvaluationTests(unittest.TestCase):
    def setUp(self):
        e, self.permit, k = fixture()
        self.draft = propose(e, self.permit, Intent('outbound-destination', 'python'), k, now=NOW)
        self.dataset = DatasetIdentity('development-cases', '1'*64, 'development')
        ref = EvidenceRef('authored-literal-development-expectation', '2'*64)
        self.cases = (Case('positive', 'python', 'app.py', '3'*64, 10, 10, 'candidate', ref),
                      Case('normal', 'python', 'app.py', '3'*64, 20, 20, 'normal', ref))
        self.rows = (self.obs('positive', (10,)), self.obs('normal'))

    def obs(self, identity, lines=(), *, gaps=(), completed=True):
        return Observation(identity, '3'*64, self.draft.identity, self.draft.kernel.implementation_sha256,
                           completed, lines, gaps)

    def evaluate(self, *, rows=None, cases=None, policy=None, dataset=None, draft=None, permit=None, now=NOW):
        return evaluate(draft or self.draft, permit or self.permit, dataset or self.dataset,
                        self.cases if cases is None else cases, self.rows if rows is None else rows,
                        policy or Thresholds(), now=now)

    def test_perfect_known_results_do_not_publish(self):
        r = self.evaluate(); self.assertTrue(r['calculation_passed'])
        self.assertEqual((r['counts']['tp'], r['counts']['tn']), (1, 1))
        self.assertFalse(r['promotion_eligible']); self.assertEqual(r['independence'], 'not_assessed_by_engine')

    def test_false_positive_fails_frozen_threshold(self):
        r = self.evaluate(rows=(self.rows[0], self.obs('normal', (20,))))
        self.assertEqual(r['counts']['fp'], 1); self.assertFalse(r['calculation_passed'])

    def test_false_negative_fails_recall(self):
        r = self.evaluate(rows=(self.obs('positive'), self.rows[1]))
        self.assertEqual(r['counts']['fn'], 1); self.assertFalse(r['calculation_passed'])

    def test_unknown_is_not_true_negative(self):
        r = self.evaluate(rows=(self.rows[0], self.obs('normal', gaps=('unresolved_call',))))
        self.assertEqual((r['counts']['unknown'], r['counts']['tn']), (1, 0)); self.assertFalse(r['calculation_passed'])

    def test_candidate_does_not_erase_same_case_gap(self):
        r = self.evaluate(rows=(self.obs('positive', (10,), gaps=('unresolved_scope',)), self.rows[1]))
        self.assertEqual((r['counts']['unknown'], r['counts']['tp']), (1, 0))
        self.assertTrue(r['cases'][0]['candidate_observed']); self.assertFalse(r['calculation_passed'])

    def test_purity_flags_require_false_not_falsy(self):
        for field in ('executable', 'production_admission'):
            with self.assertRaises(ValueError): self.evaluate(draft=replace(self.draft, **{field: 0}))

    def test_typed_kernel_required(self):
        with self.assertRaises(ValueError): self.evaluate(draft=replace(self.draft, kernel={}))

    def test_handoff_replacement_requires_redraft(self):
        with self.assertRaises(ValueError): self.evaluate(permit=replace(self.permit, handoff_sha256='4'*64))

    def test_withdrawn_mechanism_mapping_invalidates_new_evaluation(self):
        with self.assertRaises(ValueError): self.evaluate(permit=replace(self.permit, allowed_mechanisms=('request-code-write',)))

    def test_changed_mapping_receipt_requires_redraft(self):
        with self.assertRaises(ValueError): self.evaluate(permit=replace(self.permit, mapping_references=(EvidenceRef('other', '7'*64),)))

    def test_incomplete_or_nonobject_payload_has_contract_error(self):
        for raw in ('{}', '[]', '{"intent": null}', '{'):
            with self.assertRaises(ValueError): self.evaluate(draft=replace(self.draft, proposal_json=raw))

    def test_not_run_is_not_negative_or_false_negative(self):
        r = self.evaluate(rows=(self.rows[1],))
        self.assertEqual((r['counts']['not_run'], r['counts']['fn']), (1, 0)); self.assertFalse(r['calculation_passed'])

    def test_partial_with_candidate_not_invented_completed_run(self):
        r = self.evaluate(rows=(self.obs('positive', (10,), completed=False), self.rows[1]))
        self.assertEqual(r['counts']['tp'], 0); self.assertFalse(r['calculation_passed'])

    def test_outside_registered_range_does_not_match(self):
        r = self.evaluate(rows=(self.obs('positive', (99,)), self.rows[1]))
        self.assertEqual((r['counts']['outside_range'], r['counts']['fn']), (1, 1))

    def test_gap_expectation_is_separate_from_accuracy(self):
        extra = replace(self.cases[0], identity='unsupported', expected='gap', start_line=30, end_line=30)
        r = self.evaluate(cases=(*self.cases, extra), rows=(*self.rows, self.obs('unsupported', gaps=('unsupported_relation',))))
        self.assertEqual((r['counts']['gap_expected'], r['counts']['gap_matched'], r['counts']['tp']), (1, 1, 1))
        self.assertTrue(r['calculation_passed'])

    def test_gap_label_not_satisfied_by_missing_run(self):
        extra = replace(self.cases[0], identity='unsupported', expected='gap')
        r = self.evaluate(cases=(*self.cases, extra))
        self.assertEqual(r['counts']['gap_mismatch'], 1); self.assertFalse(r['calculation_passed'])

    def test_no_denominator_is_none_not_one_hundred_percent(self):
        r = self.evaluate(cases=(), rows=(), policy=Thresholds(0, 0))
        self.assertIsNone(r['precision']); self.assertIsNone(r['recall']); self.assertFalse(r['calculation_passed'])

    def test_heldout_label_does_not_prove_independence(self):
        r = self.evaluate(dataset=replace(self.dataset, usage='heldout'))
        self.assertEqual(r['independence'], 'not_assessed_by_engine'); self.assertFalse(r['promotion_eligible'])

    def test_duplicate_case_rejected(self):
        with self.assertRaises(ValueError): self.evaluate(cases=(*self.cases, self.cases[0]))

    def test_duplicate_observation_rejected(self):
        with self.assertRaises(ValueError): self.evaluate(rows=(*self.rows, self.rows[0]))

    def test_unexpected_observation_rejected(self):
        with self.assertRaises(ValueError): self.evaluate(rows=(*self.rows, self.obs('other')))

    def test_wrong_source_receipt_rejected(self):
        with self.assertRaises(ValueError): self.evaluate(rows=(replace(self.rows[0], source_sha256='4'*64), self.rows[1]))

    def test_old_draft_receipt_rejected(self):
        with self.assertRaises(ValueError): self.evaluate(rows=(replace(self.rows[0], draft_id='old'), self.rows[1]))

    def test_old_implementation_receipt_rejected(self):
        with self.assertRaises(ValueError): self.evaluate(rows=(replace(self.rows[0], implementation_sha256='4'*64), self.rows[1]))

    def test_cross_workspace_permit_rejected(self):
        with self.assertRaises(ValueError): self.evaluate(permit=replace(self.permit, workspace='elsewhere'))

    def test_revoked_experience_not_reused(self):
        with self.assertRaises(ValueError): self.evaluate(permit=replace(self.permit, current_state='withdrawn'))

    def test_expired_permit_rejected(self):
        with self.assertRaises(ValueError): self.evaluate(now=NOW+timedelta(minutes=6))

    def test_experience_expires_before_permit_rejected(self):
        e, p, k = fixture(); e = replace(e, expires_at=NOW+timedelta(minutes=1))
        d = propose(e, p, Intent('outbound-destination', 'python'), k, now=NOW)
        with self.assertRaises(ValueError): self.evaluate(draft=d, now=NOW+timedelta(minutes=2))

    def test_boolean_line_or_threshold_rejected(self):
        with self.assertRaises(ValueError): self.evaluate(cases=(replace(self.cases[0], start_line=True), self.cases[1]))
        with self.assertRaises(ValueError): self.evaluate(policy=Thresholds(minimum_candidates=True))

    def test_parent_path_rejected(self):
        with self.assertRaises(ValueError): self.evaluate(cases=(replace(self.cases[0], path='../app.py'), self.cases[1]))

    def test_changed_draft_side_fields_rejected(self):
        with self.assertRaises(ValueError): self.evaluate(draft=replace(self.draft, mechanism='another'))

    def test_actual_input_identity_not_only_dataset_label(self):
        a = self.evaluate(); b = self.evaluate(cases=(replace(self.cases[0], expectation=EvidenceRef('other-oracle', '5'*64)), self.cases[1]))
        self.assertNotEqual(a['identity'], b['identity']); self.assertNotEqual(a['cases_sha256'], b['cases_sha256'])

    def test_threshold_uses_integer_fraction(self):
        r = self.evaluate(rows=(self.rows[0], self.obs('normal', (20,))),
                          policy=Thresholds(maximum_false_positives=1, minimum_precision_ppm=500000))
        self.assertTrue(r['calculation_passed']); self.assertEqual(r['precision'], {'numerator': 1, 'denominator': 2})
