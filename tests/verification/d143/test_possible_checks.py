"""D143显式可能关系纯正负例；所有源码字节/JSON均在临时目录合成，不运行引擎。"""
from copy import deepcopy
from contextlib import ExitStack
from pathlib import Path
import argparse
import hashlib
import io
import json
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch
from xml.etree.ElementTree import Element, SubElement, ElementTree

ROOT = Path(__file__).resolve().parents[3]
for part in ('', 'src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))
from verification.d143 import possible_checks as p


def encoded(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode('utf8')


class ContractTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='d143-possible-pure-')
        self.addCleanup(self.temp.cleanup); self.root = Path(self.temp.name)
        self.stack = ExitStack(); self.addCleanup(self.stack.close)

    def write(self, relative, value):
        raw = value if type(value) is bytes else encoded(value)
        path = self.root / relative; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(raw)
        return {'path': relative, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

    def prepare(self, case_id='e0015-js-may_capsule', mutate=None):
        """仅构造用于验证判据的良性元数据；不调用NativeAdapter、lower或原生解析器。"""
        clause = next(row for row in p.CASES if row['id'] == case_id)
        folder = case_id.removeprefix('e0015-js-'); handler = folder + '/capsule_handler.js'
        group_name = 'e0015-javascript-models'
        tag = hashlib.sha256((group_name + '\x00' + case_id).encode()).hexdigest()[:16]
        name = 'case-' + tag; directory_rel = 'runtime/synthetic/' + name
        directory = self.root / directory_rel
        blobs = {handler: b'a\n' * 5 + b'x' * 400 + b'\n',
                 folder + '/capsule_bundle.js': b'benign\n' * 50,
                 folder + '/capsule_mount.js': b'benign\n' * 40}
        files = []
        for path in sorted(blobs):
            body = blobs[path]; reference = self.write('sources/' + path, body)
            files.append({'path': path, 'bytes': len(body), 'sha256': reference['sha256'],
                          'language': 'javascript', 'source_ref': reference})
        entries = {row['path']: row for row in files}
        workspace, project_id, snapshot, task = 'w-pure', 'p-' + folder, 's-' + folder, 'task-' + folder
        def span(path, lo, hi):
            body = blobs[path]
            return {'schema': 'se.source_span/1', 'protocol_version': '1.0.0-rc1', 'workspace_id': workspace,
                'project_id': project_id, 'snapshot_id': snapshot, 'path': path, 'file_sha256': entries[path]['sha256'],
                'start_byte': lo, 'end_byte': hi, 'start_line': body[:lo].count(b'\n') + 1,
                'end_line': body[:hi].count(b'\n') + 1,
                'start_column_byte': lo - (body[:lo].rfind(b'\n') + 1),
                'end_column_byte': hi - (body[:hi].rfind(b'\n') + 1)}
        def point(path, lo, hi):
            value = span(path, lo, hi)
            return {'path': path, 'bytes': entries[path]['bytes'], 'sha256': entries[path]['sha256'], 'span': value,
                'start': {'line': value['start_line'], 'col': value['start_column_byte'] + 1, 'offset': lo},
                'end': {'line': value['end_line'], 'col': value['end_column_byte'] + 1, 'offset': hi}}
        is_guard = clause['assertion'].startswith('explicit_')
        positive = clause['assertion'] == 'possible_source_path_required'
        case = {'id': case_id, 'path': handler, 'start_line': 6, 'end_line': 6, 'rule_id': 'native.sql',
                'purpose': 'unsupported_guard' if is_guard else 'positive' if positive else 'normal',
                'candidate_expected': positive, 'mechanism': '作者良性合成关系', 'case_files': [row['path'] for row in files],
                ('forbidden_model_target' if is_guard else 'requires_model_target'): p.TARGET}
        call = {'id': 'call.query', 'path': handler, 'span': span(handler, *clause['call_range']),
                'resolution': 'unknown', 'model_id': None, 'target_api': None}
        constructor = {'id': 'call.constructor', 'path': folder + '/capsule_bundle.js',
            'span': span(folder + '/capsule_bundle.js', 0, 6), 'resolution': 'model_bound',
            'model_id': 'e-i3.sequelize-instance', 'target_api': 'sequelize'}
        gaps = [{'id': 'gap.unknown', 'path': handler, 'span': deepcopy(call['span']),
                 'call_id': call['id'], 'kind': 'unknown_call', 'reason': '调用身份与效果未知'}]
        if is_guard:
            gaps.append({'id': 'gap.changed', 'path': handler, 'span': None, 'call_id': None,
                         'kind': 'binding_ambiguity', 'reason': '绑定不唯一：modified API member'})
        else:
            gaps += [{'id': 'gap.' + reason, 'path': handler, 'span': deepcopy(call['span']),
                      'call_id': call['id'], 'kind': 'binding_ambiguity', 'reason': reason} for reason in sorted(p.LOSS_GAPS)]
        plan = {'family': 'sql', 'status': 'not_observed' if is_guard else 'applicable',
                'execution': 'not_scheduled' if is_guard else 'scheduled_native',
                'rule_ids': [] if is_guard else ['native.sql'], 'api_calls': [] if is_guard else [call['id']]}
        request = {'id': task, 'workspace': workspace, 'snapshot': {'id': snapshot, 'project_id': project_id},
            'specification': {**p.IDENTITY, 'project_id': project_id,
                             'inputs': [{k: row[k] for k in ('path', 'bytes', 'sha256', 'language')} for row in files]}}
        analysis = {**{k: p.IDENTITY[k] for k in ('composition_sha256', 'rule_pack_sha256', 'model_pack_sha256')},
            'task_id': task, 'snapshot_id': snapshot, 'workspace': workspace, 'source_execution': False,
            'model_calls': 0, 'dispatch_allowed': False, 'processing_state': 'partial',
            'calls': [call, constructor], 'gaps': gaps, 'plans': [plan]}
        source = point(handler, 12, 15); sink = point(handler, *clause['call_range'])
        observations = []
        if positive:
            observations.append({'id': 'candidate.pure', 'rule_id': 'native.sql',
                'source_token': 'source:' + 'a' * 64,
                'source_model': {'id': 'e-i3.express-input', 'target': 'express.request.body.caption'},
                'sink_model': {'id': p.MODEL, 'target': p.TARGET}, 'input_location': source, 'sink_location': sink,
                'summary': p.PREFIX + '原规则说明', 'reason': p.PREFIX + '原规则依据',
                'classification': 'candidate_only', 'review_required': True,
                'evidence': {'state': 'partial_static', 'runtime_trace': False, 'security_confirmation': False,
                    'gaps': sorted(p.LOSS_GAPS), 'paths': [[{'id': 'proof.source', 'operation': 'rule_source',
                                                         'location': source}]]}})
        activations = [{'model': 'e-i3.express-input', 'target': 'express.request.body.caption'},
                       {'model': 'e-i3.sequelize-instance', 'target': 'sequelize'}]
        if not is_guard: activations.append({'model': p.MODEL, 'target': p.TARGET})
        coverage = [{**row, 'state': 'partial', 'reasons': ['unknown_callee']} for row in request['specification']['inputs']]
        raw = {**{k: p.IDENTITY[k] for k in ('composition_sha256', 'rule_pack_sha256', 'model_pack_sha256')},
            'task_id': task, 'snapshot_id': snapshot, 'workspace': workspace, 'source_execution': False,
            'security_confirmation': False, 'control_stop': None, 'analysis_state': 'partial',
            'coverage': coverage, 'observations': observations, 'observation_count': len(observations),
            'model_activations': activations}
        normalized = {**deepcopy(raw), 'project_analysis': analysis, 'file_coverage': coverage, 'gaps': ['原整体缺口']}
        if mutate: mutate(request, raw, normalized, analysis)
        refs = {}
        for file, value in (('request.json', request), ('raw.json', raw), ('normalized.json', normalized),
                            ('project-analysis.json', analysis)):
            refs[file] = self.write(directory_rel + '/' + file, value)
        row = {'case_id': case_id, 'original_group': group_name, 'name': name, 'directory': str(directory),
               'task_id': task, 'snapshot_id': snapshot, 'evidence_refs': refs, 'passed': True}
        original_scope = {'projects': [{'name': group_name, 'files': files, 'model_cases': [case]}], 'expected_case_count': 1}
        self.stack.enter_context(patch.object(p, 'BINDING_REF', self.write('binding.json', {'fixture': True})))
        self.stack.enter_context(patch.object(p, 'ORIGINAL_SCOPE_REF', self.write('scope.json', original_scope)))
        self.stack.enter_context(patch.object(p, 'ORIGINAL_EXECUTION_REF', self.write('execution.json', {'projects': [row]})))
        self.execution = {'projects': [deepcopy(row)]}
        self.scope = {'projects': [{'name': name, 'files': files, 'model_cases': [case]}], 'expected_case_count': 1}
        self.original = Mock(side_effect=AssertionError('四个具名假设不能掉回旧bound谓词'))
        return self

    def check(self, sidecar=None):
        return p.typed_model_expectations(self.original, self.execution, self.scope,
                                         root=self.root, sidecar=sidecar)

    def reject(self, code, mutate, case='e0015-js-may_capsule'):
        self.prepare(case, mutate)
        with self.assertRaisesRegex(ValueError, code): self.check()

    def test_positive_uses_supported_possible_relation_not_public_bound(self):
        out = self.prepare().check()[0]
        self.assertTrue(out['candidate_observed']); self.assertEqual(out['public_receiver_identity'], 'unknown')
        self.assertEqual(out['formal_outcome'], 'unknown'); self.assertFalse(out['security_confirmation'])
        self.original.assert_not_called()

    def test_normal_has_supported_relation_but_no_fabricated_candidate_or_safety(self):
        out = self.prepare('e0015-js-may_normal').check()[0]
        self.assertFalse(out['candidate_observed']); self.assertEqual(out['formal_outcome'], 'unknown')
        self.assertEqual(out['candidate_ids'], []); self.assertTrue(out['source_gaps']); self.assertEqual(out['global_gaps'], ['原整体缺口'])

    def test_query_changed_guard_requires_positive_context_and_explicit_gap(self):
        self.assertEqual(self.prepare('e0015-js-may_query_changed').check()[0]['typed_assertion'], 'explicit_query_change_guard')

    def test_field_changed_guard_requires_positive_context_and_explicit_gap(self):
        self.assertEqual(self.prepare('e0015-js-may_field_changed').check()[0]['typed_assertion'], 'explicit_field_change_guard')

    def test_contract_has_only_two_remaps_and_two_guard_strengthenings(self):
        document = p.sidecar_document()
        self.assertEqual((document['semantic_remaps'], document['guard_strengthenings']), (2, 2))
        self.assertTrue(document['ordinary_predicate_unchanged']); self.assertFalse(document['source_or_expectation_bytes_changed'])

    def test_json_roundtrip_sidecar_is_accepted(self):
        self.prepare(); self.check(json.loads(json.dumps(p.sidecar_document())))

    def test_changed_sidecar_is_rejected(self):
        self.prepare(); sidecar = p.sidecar_document(); sidecar['cases'][0]['assertion'] = 'any_unknown_query'
        with self.assertRaisesRegex(ValueError, 'SIDECAR_CHANGED'): self.check(sidecar)

    def test_wrong_rule_or_model_digest_is_rejected(self):
        self.reject('METHOD_IDENTITY', lambda req, *_: req['specification'].update(model_pack_sha256='0' * 64))

    def test_forged_public_bound_identity_is_rejected(self):
        self.reject('PUBLIC_IDENTITY_NOT_BOUND', lambda req, raw, norm, analysis: analysis['calls'][0].update(resolution='model_bound', model_id=p.MODEL))

    def test_plain_unknown_query_without_model_activation_is_not_supported(self):
        self.reject('SUPPORTED_HYPOTHESIS_REQUIRED', lambda req, raw, *_: raw.update(model_activations=raw['model_activations'][:2]))

    def test_no_sql_plan_is_not_supported(self):
        self.reject('SQL_PLAN_REQUIRED', lambda req, raw, norm, analysis: analysis.update(plans=[]))

    def test_plan_call_reference_must_be_same_unknown_call(self):
        self.reject('SUPPORTED_HYPOTHESIS_REQUIRED', lambda req, raw, norm, analysis: analysis['plans'][0].update(api_calls=['another-case-call']))

    def test_call_full_span_is_required_not_just_same_line(self):
        self.reject('CALL_REQUIRED', lambda req, raw, norm, analysis: analysis['calls'][0]['span'].update(end_byte=310))

    def test_missing_actual_call_is_not_filled_by_candidate(self):
        self.reject('CALL_REQUIRED', lambda req, raw, norm, analysis: analysis.update(calls=analysis['calls'][1:]))

    def test_normal_without_context_does_not_pass_from_zero_candidates(self):
        self.reject('CONSTRUCTOR_PROOF_REQUIRED', lambda req, raw, norm, analysis: analysis.update(calls=analysis['calls'][:1]), 'e0015-js-may_normal')

    def test_normal_cannot_discard_possible_identity_gap(self):
        self.reject('LOSS_GAPS_REQUIRED', lambda req, raw, norm, analysis: analysis.update(gaps=[g for g in analysis['gaps'] if g['reason'] != 'possible_receiver_identity']), 'e0015-js-may_normal')

    def test_positive_without_source_path_is_rejected(self):
        self.reject('SOURCE_PATH_REQUIRED', lambda req, raw, *_: raw['observations'][0]['evidence'].update(paths=[]))

    def test_partial_not_upgraded_to_supported_or_confirmed(self):
        self.reject('CANDIDATE_GAPS', lambda req, raw, *_: raw['observations'][0]['evidence'].update(state='model_supported_static'))

    def test_confirmed_candidate_is_rejected(self):
        self.reject('CANDIDATE_PURPOSE', lambda req, raw, *_: raw['observations'][0].update(classification='confirmed'))

    def test_candidate_loss_gaps_cannot_be_cleared(self):
        self.reject('CANDIDATE_GAPS', lambda req, raw, *_: raw['observations'][0]['evidence'].update(gaps=['possible_receiver_identity']))

    def test_same_gap_from_another_case_does_not_count(self):
        self.reject('CALL_GAP_REQUIRED', lambda req, raw, norm, analysis: [g.update(path='another/handler.js') for g in analysis['gaps']])

    def test_guard_cannot_pass_with_empty_bound_list(self):
        self.reject('CONSTRUCTOR_PROOF_REQUIRED', lambda req, raw, norm, analysis: analysis.update(calls=analysis['calls'][:1]), 'e0015-js-may_query_changed')

    def test_guard_cannot_pass_without_explicit_change_gap(self):
        self.reject('EXPLICIT_CHANGE_GAP_REQUIRED', lambda req, raw, norm, analysis: analysis.update(gaps=analysis['gaps'][:1]), 'e0015-js-may_field_changed')

    def test_guard_hypothesis_activation_leak_is_rejected(self):
        self.reject('GUARD_NOT_APPLIED', lambda req, raw, *_: raw['model_activations'].append({'model': p.MODEL, 'target': p.TARGET}), 'e0015-js-may_query_changed')

    def test_old_case_bytes_are_not_mutated(self):
        self.prepare(); old = deepcopy(self.scope); self.check(); self.assertEqual(self.scope, old)

    def test_cross_case_scope_cannot_borrow_result(self):
        self.prepare(); self.scope['projects'][0]['model_cases'][0]['id'] = 'e0015-js-may_normal'
        with self.assertRaisesRegex(ValueError, 'ORIGINAL_CASE_CHANGED'): self.check()

    def test_changed_actual_source_bytes_are_rejected(self):
        self.prepare(); ref = self.scope['projects'][0]['files'][0]['source_ref']
        (self.root / ref['path']).write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'REF_CHANGED'): self.check()

    def test_forged_ref_outside_case_is_rejected(self):
        self.prepare(); self.execution['projects'][0]['evidence_refs']['raw.json']['path'] = 'runtime/other/raw.json'
        with self.assertRaisesRegex(ValueError, 'ORIGINAL_EXECUTION_CHANGED'): self.check()

    def test_ordinary_case_delegates_original_predicate_unchanged(self):
        original = Mock(return_value=['original-result'])
        execution = {'projects': []}; scope = {'expected_case_count': 1, 'projects': [{'model_cases': [{'id': 'ordinary', 'requires_model_target': 'child_process.exec'}]}]}
        self.assertEqual(p.typed_model_expectations(original, execution, scope), ['original-result'])
        original.assert_called_once_with(execution, scope)

    def test_unknown_hypothesis_case_cannot_use_broad_fallback(self):
        original = Mock(); scope = {'expected_case_count': 1, 'projects': [{'model_cases': [{'id': 'another-may', 'requires_model_target': p.TARGET}]}]}
        with self.assertRaisesRegex(ValueError, 'UNDECLARED_HYPOTHESIS_CASE'):
            p.typed_model_expectations(original, {}, scope)
        original.assert_not_called()


class RecordedResult(unittest.TextTestResult):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs); self.names = []
    def startTest(self, test):
        self.names.append(test.id()); super().startTest(test)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__); parser.add_argument('--evidence-dir', required=True)
    args = parser.parse_args(); stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2, resultclass=RecordedResult).run(
        unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__]))
    output = stream.getvalue(); print(output, end='')
    destination = Path(args.evidence_dir); destination.mkdir(parents=True, exist_ok=False)
    (destination / 'python.log').write_text(output, encoding='utf8')
    xml = Element('testsuite', name='d143-possible-pure', tests=str(result.testsRun),
        failures=str(len(result.failures)), errors=str(len(result.errors)))
    failed = {case.id(): trace for case, trace in [*result.failures, *result.errors]}
    for name in result.names:
        node = SubElement(xml, 'testcase', name=name)
        if name in failed: SubElement(node, 'failure').text = failed[name]
    # 使用XML规范编码名，保留中文失败原件的标准解析兼容性。
    ElementTree(xml).write(destination / 'junit.xml', encoding='utf-8', xml_declaration=True)
    (destination / 'result.json').write_text(json.dumps({'schema': 'd143-possible-pure/1',
        'tests_run': result.testsRun, 'passed': result.wasSuccessful(), 'docker_calls': 0,
        'native_execution': False, 'model_calls': 0}, indent=2) + '\n', encoding='utf8')
    sys.exit(0 if result.wasSuccessful() else 1)
