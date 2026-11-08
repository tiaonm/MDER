# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Evidence-bound evaluator regressions. Fixtures never count as real target runs."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

W = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location('b017_evaluate', W / 'tools/b017_blackbox/evaluate.py')
ev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ev)


class TestEvaluate(unittest.TestCase):
    def setUp(self):
        self.temp_parent = (W / 'runtime/b017/test-temp').resolve()
        self.temp_parent.mkdir(parents=True, exist_ok=True)
        self.work = Path(tempfile.mkdtemp(prefix='b017-evaluator-', dir=self.temp_parent)).resolve()
        self.case = self.work / 'case'
        self.case.mkdir()
        self.ids = []
        self.write('original/scope.json', {'schema': 'b017-scope/v1', 'analysis_id': 'b017-test-fixture',
                   'profile_id': ev.PROFILE, 'target_ref': 'fixture-only', 'formal_expected': 15,
                   'trace_delivery': 'absent'})
        for round_number in (1, 2, 3):
            roles = ('baseline_before', 'false', 'true', 'literal', 'baseline_after') if round_number == 2 else ev.ROLES
            for role in roles:
                request_id = 'r' + str(round_number) + '-' + role
                self.ids.append(request_id)
                self.write('original/http/' + request_id + '/request.json', {
                    'schema': 'b017-http-request/v1', 'request_id': request_id, 'phase': 'formal',
                    'round': round_number, 'role': role, 'method': 'GET', 'url': ev.URL,
                    'q': ev.QUERIES[role], 'started_at': '2026-10-26T00:00:00+00:00'})
                self.body(request_id, [2, 1] if role in ('baseline_before', 'baseline_after', 'true') else [])
        self.write('original/collection.json', {'schema': 'b017-http-collection/v1', 'formal_request_ids': self.ids})

    def tearDown(self):
        # Only files created under this testcase's checked temporary directory.
        import shutil
        self.assertTrue(self.work.is_relative_to(self.temp_parent)
                        and self.temp_parent.is_relative_to(W / 'runtime/b017')
                        and self.work.name.startswith('b017-evaluator-'))
        shutil.rmtree(self.work)

    def write(self, relative, value):
        path = self.case / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value, ensure_ascii=False, allow_nan=False), encoding='utf-8')

    def read(self, relative):
        return json.loads((self.case / relative).read_text(encoding='utf-8'))

    def body(self, request_id, ids):
        body = {'status': 'success', 'data': [{'id': i, 'name': 'synthetic product ' + str(i)} for i in ids]}
        self.write('original/http/' + request_id + '/body.json', body)
        raw = (self.case / 'original/http' / request_id / 'body.json').read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        self.write('original/http/' + request_id + '/response.json', {
            'schema': 'b017-http-response/v1', 'request_id': request_id, 'status': 200, 'error': None,
            'content_type': 'application/json; charset=utf-8', 'body_sha256': digest,
            'stored_body_sha256': digest, 'bytes_received': len(raw),
            'finished_at': '2026-10-26T00:00:00.010000+00:00', 'elapsed_seconds': 0.01})

    def evaluate(self):
        return ev.evaluate_case(self.case)

    def assert_unconfirmed(self, candidate=False):
        result = self.evaluate()
        self.assertEqual(result['normalized_code'], 'inconclusive')
        self.assertEqual(result['normalized_value'], '无法判定')
        self.assertEqual(result['candidate'], candidate)
        return result

    def test_three_complete_controlled_differences_are_only_candidate(self):
        result = self.assert_unconfirmed(True)
        self.assertEqual(result['reason'], 'http_candidate_sql_trace_absent')
        self.assertEqual(result['formal_started'], 15)
        self.assertEqual(result['formal_completed'], 15)

    def test_saved_result_and_source_truth_cannot_create_confirmation(self):
        self.write('result.json', {'normalized_code': 'finding', 'candidate': True})
        scope = self.read('original/scope.json')
        scope.update(sample_label='vulnerable', source_truth='confirmed SQL injection')
        self.write('original/scope.json', scope)
        self.assert_unconfirmed(True)

    def test_saved_result_cannot_replace_missing_response(self):
        (self.case / 'original/http/r1-true/response.json').unlink()
        self.write('result.json', {'normalized_code': 'finding', 'candidate': True})
        self.assert_unconfirmed()

    def test_partial_rounds_do_not_form_candidate(self):
        self.write('original/collection.json', {'schema': 'b017-http-collection/v1', 'formal_request_ids': self.ids[:5]})
        result = self.assert_unconfirmed()
        self.assertEqual(result['formal_started'], 5)

    def test_no_formal_requests_is_not_executed(self):
        self.write('original/collection.json', {'schema': 'b017-http-collection/v1', 'formal_request_ids': []})
        result = self.evaluate()
        self.assertEqual(result['normalized_code'], 'not_executed')
        self.assertEqual(result['formal_started'], 0)

    def test_missing_collection_does_not_invent_zero(self):
        (self.case / 'original/collection.json').unlink()
        result = self.assert_unconfirmed()
        self.assertIsNone(result['formal_started'])
        self.assertIsNone(result['formal_completed'])

    def test_no_http_difference_is_not_safe_or_negative(self):
        for n in (1, 2, 3):
            self.body('r' + str(n) + '-false', [1, 2])
        result = self.assert_unconfirmed()
        self.assertEqual(result['reason'], 'http_no_candidate_sql_trace_absent')

    def test_baseline_change_within_round_rejects_candidate(self):
        self.body('r1-baseline_after', [1])
        self.assert_unconfirmed()

    def test_baseline_change_across_rounds_rejects_candidate(self):
        for role in ('baseline_before', 'true', 'baseline_after'):
            self.body('r2-' + role, [3])
        self.assert_unconfirmed()

    def test_nonempty_literal_control_rejects_candidate(self):
        self.body('r3-literal', [1])
        self.assert_unconfirmed()

    def test_status_or_length_difference_without_valid_data_rejects(self):
        p = 'original/http/r1-false/response.json'
        response = self.read(p)
        response['status'] = 500
        self.write(p, response)
        self.assert_unconfirmed()

    def test_duplicate_product_ids_reject_candidate(self):
        self.body('r1-true', [1, 1, 2])
        self.assert_unconfirmed()

    def test_boolean_is_not_a_product_id(self):
        self.body('r1-true', [True, 2])
        self.assert_unconfirmed()

    def test_body_tampering_is_not_a_valid_response(self):
        p = self.case / 'original/http/r1-true/body.json'
        p.write_bytes(p.read_bytes() + b' ')
        self.assert_unconfirmed()

    def test_response_id_cannot_attach_another_body(self):
        p = 'original/http/r1-true/response.json'
        r = self.read(p)
        r['request_id'] = 'r1-false'
        self.write(p, r)
        self.assert_unconfirmed()

    def test_duplicate_round_role_is_not_a_complete_set(self):
        p = 'original/http/r1-false/request.json'
        r = self.read(p)
        r.update(role='true', q=ev.QUERIES['true'])
        self.write(p, r)
        self.assert_unconfirmed()

    def test_duplicate_collection_id_rejects(self):
        ids = list(self.ids)
        ids[-1] = ids[0]
        self.write('original/collection.json', {'schema': 'b017-http-collection/v1', 'formal_request_ids': ids})
        self.assert_unconfirmed()

    def test_collection_order_cannot_relabel_nonserial_observations(self):
        ids = list(self.ids)
        ids[1], ids[2] = ids[2], ids[1]
        self.write('original/collection.json', {'schema': 'b017-http-collection/v1', 'formal_request_ids': ids})
        self.assert_unconfirmed()

    def test_error_http_response_is_completed_but_not_valid_candidate(self):
        p = 'original/http/r1-true/response.json'
        response = self.read(p)
        response['status'] = 500
        self.write(p, response)
        result = self.assert_unconfirmed()
        self.assertEqual(result['formal_completed'], 15)

    def test_arbitrary_origin_and_method_refused(self):
        for field, value in [('url', 'http://192.0.2.1/rest/products/search'), ('method', 'POST')]:
            with self.subTest(field=field):
                p = 'original/http/r1-true/request.json'
                old = self.read(p)
                changed = dict(old)
                changed[field] = value
                self.write(p, changed)
                self.assert_unconfirmed()
                self.write(p, old)

    def test_payload_not_in_frozen_pair_refused(self):
        p = 'original/http/r1-true/request.json'
        r = self.read(p)
        r['q'] += 'extra'
        self.write(p, r)
        self.assert_unconfirmed()

    def test_unknown_response_field_refused(self):
        p = 'original/http/r1-true/response.json'
        r = self.read(p)
        r['cached_product_ids'] = [1, 2]
        self.write(p, r)
        self.assert_unconfirmed()

    def test_unknown_or_credential_product_field_refused(self):
        p = 'original/http/r1-true/body.json'
        body = self.read(p)
        body['data'][0]['password'] = 'not-a-real-password'
        self.write(p, body)
        raw = (self.case / p).read_bytes()
        q = 'original/http/r1-true/response.json'
        response = self.read(q)
        response['stored_body_sha256'] = hashlib.sha256(raw).hexdigest()
        self.write(q, response)
        self.assert_unconfirmed()

    def test_nested_credential_in_known_product_field_is_not_closed_shape(self):
        p = 'original/http/r1-true/body.json'
        body = self.read(p)
        body['data'][0]['name'] = {'password': 'fixture-no-secret'}
        self.write(p, body)
        raw = (self.case / p).read_bytes()
        q = 'original/http/r1-true/response.json'
        response = self.read(q)
        response['stored_body_sha256'] = hashlib.sha256(raw).hexdigest()
        self.write(q, response)
        self.assert_unconfirmed()

    def test_alternate_images_nested_unknown_field_is_rejected(self):
        p = 'original/http/r1-true/body.json'
        body = self.read(p)
        body['data'][0]['alternateImages'] = [{'file': 'fixture.png', 'secret': 'not-real'}]
        self.write(p, body)
        raw = (self.case / p).read_bytes()
        q = 'original/http/r1-true/response.json'
        response = self.read(q)
        response['stored_body_sha256'] = hashlib.sha256(raw).hexdigest()
        self.write(q, response)
        self.assert_unconfirmed()

    def test_non_json_error_page_never_forms_candidate(self):
        p = self.case / 'original/http/r1-false/body.json'
        p.write_text('<html>challenge</html>', encoding='utf-8')
        q = 'original/http/r1-false/response.json'
        r = self.read(q)
        r.update(content_type='text/html', stored_body_sha256=hashlib.sha256(p.read_bytes()).hexdigest())
        self.write(q, r)
        self.assert_unconfirmed()

    def test_forged_trace_delivery_does_not_unlock_confirmation(self):
        scope = self.read('original/scope.json')
        scope['trace_delivery'] = 'present'
        self.write('original/scope.json', scope)
        self.assert_unconfirmed()

    def test_request_id_path_escape_refused(self):
        self.write('original/collection.json', {'schema': 'b017-http-collection/v1', 'formal_request_ids': ['../../outside']})
        self.assert_unconfirmed()

    def test_duplicate_json_keys_refused(self):
        (self.case / 'original/http/r1-true/body.json').write_text('{"status":"success","status":"success","data":[]}', encoding='utf-8')
        self.assert_unconfirmed()

    def test_missing_scope_never_invents_analysis_id(self):
        (self.case / 'original/scope.json').unlink()
        result = self.assert_unconfirmed()
        self.assertIsNone(result['analysis_id'])


if __name__ == '__main__':
    unittest.main()
