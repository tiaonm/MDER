"""D142平台纯契约：只用良性字节/元数据，不运行引擎、Docker、服务或模型。"""
from copy import deepcopy
from pathlib import Path
import argparse
import io
import json
import sys
import tempfile
import time
import unittest
from unittest.mock import patch
from xml.etree.ElementTree import Element, SubElement, ElementTree

ROOT = Path(__file__).resolve().parents[3]
for part in ('', 'src'):
    sys.path.insert(0, str(ROOT / part))
from engine_protocol.rules import digest
from product_console.security import native_adapter as a, native_tool as tool, native_candidate as candidate
from product_console.security import native_reader as reader, contracts as c
from product_console.security.findings import Findings


def fixture():
    """作者良性文本只承载坐标；候选是合成元数据，不把它当真实效果成绩。"""
    body = b'input\nquery\n'
    entry = {'path': 'benign.js', 'bytes': len(body), 'sha256': digest(body), 'language': 'javascript'}
    def location(lo, hi):
        line = body[:lo].count(b'\n') + 1
        column = lo - (body[:lo].rfind(b'\n') + 1)
        end_line = body[:hi].count(b'\n') + 1
        end_column = hi - (body[:hi].rfind(b'\n') + 1)
        span = {'schema': 'se.source_span/1', 'protocol_version': '1.0.0-rc1',
            'workspace_id': 'w-d142-pure', 'project_id': 'p-d142-pure', 'snapshot_id': 's-d142-pure',
            'path': entry['path'], 'file_sha256': entry['sha256'], 'start_byte': lo, 'end_byte': hi,
            'start_line': line, 'end_line': end_line, 'start_column_byte': column, 'end_column_byte': end_column}
        return {'path': entry['path'], 'bytes': len(body), 'sha256': entry['sha256'], 'span': span,
            'start': {'line': line, 'col': column + 1, 'offset': lo},
            'end': {'line': end_line, 'col': end_column + 1, 'offset': hi}}
    source, sink = location(0, 5), location(6, 11)
    row = {'schema': 'se.rule_candidate/1', 'source_token': 'source:' + 'd' * 64,
        'rule_id': 'native.sql', 'cwe': 'CWE-89', 'summary': a.POSSIBLE_PREFIX + '规则说明',
        'reason': a.POSSIBLE_PREFIX + '规则依据', 'repair': '复核输入关系', 'severity': 'high',
        'source': {k: sink[k] for k in ('path', 'bytes', 'sha256')}, 'start': sink['start'], 'end': sink['end'],
        'sink_location': sink, 'input_location': source,
        'source_model': {'id': 'benign.input', 'target': 'benign.input'},
        'sink_model': {'id': a.POSSIBLE_SINK_MODEL, 'target': a.POSSIBLE_TARGET},
        'conditions': ['接收者身份未证明，仅为需复核的可能风险。'],
        'evidence': {'format': 'native-static-path/v1', 'state': 'partial_static', 'runtime_trace': False,
            'security_confirmation': False, 'gaps': ['possible_receiver_identity', 'receiver_binding_lost'],
            'paths': [[{'id': 'proof.benign', 'operation': 'rule_source', 'location': source,
                       'model_refs': ['b' * 64], 'summary_refs': [], 'unknown_reasons': []}]]},
        'classification': 'candidate_only', 'review_required': True,
        'workspace': 'w-d142-pure', 'snapshot_id': 's-d142-pure',
        'rule_pack_sha256': 'a' * 64, 'model_pack_sha256': 'b' * 64}
    spec = {'rule_pack': a.POSSIBLE_PACK, 'adapter_version': 'native-i3-adapter/0.1.0-rc1',
        'rule_pack_sha256': 'a' * 64, 'model_pack_sha256': 'b' * 64, 'composition_sha256': 'c' * 64,
        'selected_rules': ['native.sql'], 'project_id': 'p-d142-pure', 'inputs': [entry],
        'unsupported_file_count': 0, 'excluded_count': 0, 'gaps': ['原范围缺口不删'],
        'project_inventory': [{k: entry[k] for k in ('path', 'bytes', 'sha256')}],
        'project_source_sha256': 'e' * 64}
    raw = {'schema': 'se.rule_result/1', 'engine': 'native-sast', 'engine_version': '0.2.0-rc1',
        'rule_stage_version': '0.2.0-rc1', 'task_id': 'task-d142-pure', 'workspace': row['workspace'],
        'snapshot_id': row['snapshot_id'], 'source_execution': False, 'security_confirmation': False,
        **{k: spec[k] for k in ('rule_pack_sha256', 'model_pack_sha256', 'composition_sha256', 'selected_rules')},
        'analysis_state': 'partial', 'control_stop': None, 'observations': [row], 'observation_count': 1,
        'coverage': [{**entry, 'state': 'partial', 'reasons': ['possible_receiver_identity']}],
        'tool_errors': [], 'diagnostics': [], 'model_activations': [],
        'sanitizer_suppressed_path_count': 0, 'gaps': ['保留整体缺口'], 'limits': {}, 'elapsed_ms': 1}
    fingerprint(row, spec)
    call = {'id': 'call.benign', 'path': entry['path'], 'span': sink['span'],
            'resolution': 'unknown', 'target_api': None, 'model_id': None}
    analysis = {'calls': [call], 'input_sha256': spec['project_source_sha256']}
    request = {'id': raw['task_id'], 'workspace': raw['workspace'], 'snapshot': {'id': row['snapshot_id']},
               'specification': spec, 'plan_sha256': 'f' * 64}
    return body, entry, spec, raw, analysis, request


def fingerprint(row, spec):
    sink = row['sink_location']
    row['fingerprint'] = digest({'rule': row['rule_id'], 'path': sink['path'], 'source_sha256': sink['sha256'],
        'start': sink['start'], 'end': sink['end'], 'source_token': row['source_token'],
        'rule_pack_sha256': spec['rule_pack_sha256'], 'model_pack_sha256': spec['model_pack_sha256']})
    row['id'] = 'candidate.' + row['fingerprint']


class FixtureCase(unittest.TestCase):
    def setUp(self):
        self.body, self.entry, self.spec, self.raw, self.analysis, self.request = fixture()
        self.row = self.raw['observations'][0]

    def check(self):
        return a.validate_raw(self.raw, self.spec, lambda _e: self.body,
            task_id=self.request['id'], workspace=self.request['workspace'], snapshot_id=self.request['snapshot']['id'])


class RawContractTests(FixtureCase):
    def test_new_pack_is_explicit_project_format_without_default_change(self):
        self.assertEqual(tool.pack_version(a.POSSIBLE_PACK), ('native-i3-adapter/0.1.0-rc1', '0.2.0-rc1'))
        self.assertTrue(tool.project_format(a.POSSIBLE_PACK))
        self.assertEqual(tool.PACK, 'native-source/0.2.0-rc1')

    def test_no_placeholder_candidate_admission(self):
        values = [p for p in candidate.PROFILES if p.revision.startswith('e0015-')]
        if not values:
            with self.assertRaisesRegex(ValueError, 'REVISION_UNKNOWN'):
                candidate.profile('e0015-i3')
        for profile in values:
            self.assertEqual(profile.parent, '6b5b73969264f3e9baa2a65d590385100af8a2144b457d7f9212e3214e5b50e2')
            for value in (profile.increment_manifest, profile.increment_archive):
                self.assertRegex(value, '^[0-9a-f]{64}$'); self.assertNotEqual(value, '0' * 64)

    def test_possible_raw_keeps_candidate_and_unknown(self):
        before = deepcopy(self.raw)
        self.assertIs(self.check(), self.raw)
        self.assertEqual(self.raw, before)
        self.assertFalse(self.raw['security_confirmation'])

    def test_hypothesis_is_not_enabled_in_old_package(self):
        self.spec['rule_pack'] = 'e-development-mechanisms/0.2.2-rc1'
        with self.assertRaisesRegex(ValueError, 'POSSIBLE_PACK_OR_RULE'): self.check()

    def test_wrong_rule_does_not_borrow_hypothesis(self):
        self.row['rule_id'] = 'native.command'; self.spec['selected_rules'] = ['native.command']
        self.raw['selected_rules'] = ['native.command']; fingerprint(self.row, self.spec)
        with self.assertRaisesRegex(ValueError, 'POSSIBLE_PACK_OR_RULE'): self.check()

    def test_hypothesis_target_cannot_claim_bound_identity(self):
        self.row['sink_model']['target'] = 'sequelize.instance.query'
        with self.assertRaisesRegex(ValueError, 'POSSIBLE_TARGET'): self.check()

    def test_hypothesis_target_has_no_extra_permission_field(self):
        self.row['sink_model']['binding'] = 'proved'
        with self.assertRaisesRegex(ValueError, 'POSSIBLE_TARGET'): self.check()

    def test_model_supported_state_is_forbidden_for_possible(self):
        self.row['evidence']['state'] = 'model_supported_static'
        with self.assertRaisesRegex(ValueError, 'POSSIBLE_CLASSIFICATION'): self.check()

    def test_receiver_gap_is_required(self):
        self.row['evidence']['gaps'] = ['receiver_binding_lost', 'summary_partial']
        with self.assertRaisesRegex(ValueError, 'POSSIBLE_GAPS'): self.check()

    def test_identity_marker_without_loss_reason_is_insufficient(self):
        self.row['evidence']['gaps'] = ['possible_receiver_identity'] * 2
        with self.assertRaisesRegex(ValueError, 'POSSIBLE_GAPS'): self.check()

    def test_empty_gap_is_not_loss_evidence(self):
        self.row['evidence']['gaps'] = ['possible_receiver_identity', '']
        with self.assertRaisesRegex(ValueError, 'POSSIBLE_GAPS'): self.check()

    def test_actual_source_path_is_required(self):
        self.row['evidence']['paths'] = []
        with self.assertRaisesRegex(ValueError, 'POSSIBLE_SOURCE_PATH'): self.check()

    def test_source_path_cannot_refer_to_another_location(self):
        self.row['evidence']['paths'][0][0]['location'] = deepcopy(self.row['sink_location'])
        with self.assertRaisesRegex(ValueError, 'POSSIBLE_SOURCE_PATH'): self.check()

    def test_missing_source_model_does_not_publish_possible(self):
        self.row['source_model'] = None
        with self.assertRaisesRegex(ValueError, 'POSSIBLE_SOURCE_PATH'): self.check()

    def test_missing_conditions_are_rejected(self):
        self.row['conditions'] = []
        with self.assertRaisesRegex(ValueError, 'POSSIBLE_GAPS'): self.check()

    def test_ordinary_old_candidate_is_not_reclassified(self):
        self.spec['rule_pack'] = 'e-development-mechanisms/0.2.2-rc1'
        self.row['sink_model'] = {'id': 'e-i3.javascript-sql', 'target': 'sequelize.instance.query'}
        self.row['evidence']['state'] = 'model_supported_static'
        self.assertEqual(self.check()['observations'][0]['sink_model']['id'], 'e-i3.javascript-sql')


class CallIdentityTests(FixtureCase):
    """沿公开调用原件核身份；不重新运行lowering或补造调用事实。"""
    def calls(self):
        return a.validate_candidate_calls(self.raw, self.spec, self.analysis)

    def test_possible_call_remains_unknown_with_no_model(self): self.calls()

    def test_possible_cannot_masquerade_as_model_bound(self):
        self.analysis['calls'][0]['resolution'] = 'model_bound'
        with self.assertRaisesRegex(ValueError, 'POSSIBLE_NOT_BOUND'): self.calls()

    def test_possible_call_cannot_carry_a_model_id(self):
        self.analysis['calls'][0]['model_id'] = a.POSSIBLE_SINK_MODEL
        with self.assertRaisesRegex(ValueError, 'POSSIBLE_NOT_BOUND'): self.calls()

    def test_missing_call_is_not_inferred_from_candidate(self):
        self.analysis['calls'] = []
        with self.assertRaisesRegex(ValueError, 'CALL_IDENTITY'): self.calls()

    def test_duplicate_call_is_not_guessed(self):
        self.analysis['calls'] *= 2
        with self.assertRaisesRegex(ValueError, 'CALL_IDENTITY'): self.calls()

    def test_wrong_source_span_does_not_match(self):
        self.analysis['calls'][0]['span'] = deepcopy(self.row['input_location']['span'])
        with self.assertRaisesRegex(ValueError, 'CALL_IDENTITY'): self.calls()

    def test_ordinary_new_candidate_keeps_original_evidence_contract(self):
        self.row['sink_model'] = {'id': 'e-i3.javascript-sql', 'target': 'sequelize.instance.query'}
        self.calls()

    def test_ordinary_candidate_public_map_truncation_does_not_erase_raw_evidence(self):
        self.row['sink_model'] = {'id': 'e-i3.javascript-sql', 'target': 'sequelize.instance.query'}
        before = deepcopy(self.raw)
        self.analysis['calls'] = []
        self.calls()
        self.assertEqual(self.check()['observations'], before['observations'])
        self.assertEqual(self.row['evidence']['paths'], before['observations'][0]['evidence']['paths'])

    def test_new_candidate_without_public_analysis_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'CALLS_REQUIRED'):
            a.validate_candidate_calls(self.raw, self.spec, None)

    def test_legacy_call_projection_is_not_rewritten(self):
        self.spec['rule_pack'] = 'e-development-mechanisms/0.2.2-rc1'
        a.validate_candidate_calls(self.raw, self.spec, None)

    def test_adapter_parse_executes_call_identity_guard(self):
        # unbundle/schema单独已有契约；这里替身只隔离项目协议，实测本适配器的新增接线。
        with patch('engine_protocol.project.unbundle', return_value=(self.raw, self.analysis)), \
             patch('engine_protocol.project.validate_bound'):
            self.analysis['calls'][0]['resolution'] = 'model_bound'
            with self.assertRaisesRegex(ValueError, 'POSSIBLE_NOT_BOUND'):
                a.NativeAdapter().parse({'stdout': b'{}', 'request': self.request, 'reader': lambda _e: self.body})


class ReaderProjectionTests(unittest.TestCase):
    def setUp(self):
        self.body, self.entry, self.spec, self.raw, self.analysis, self.request = fixture()
        self.row = self.raw['observations'][0]
        self.temp = tempfile.TemporaryDirectory(prefix='d142-platform-pure-')
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.rules = {'rules': [{'id': 'native.sql', 'title': '规则说明', 'reason': '规则依据',
            'repair': '复核输入关系', 'severity': 'high', 'cwe': 'CWE-89'}]}
        self.models = {'version': '0.2.3-rc1', 'models': [
            {'id': a.POSSIBLE_SINK_MODEL, 'rule': 'native.sql', 'role': 'sink'},
            {'id': 'benign.input', 'role': 'source'}]}

    def read(self):
        for name, doc in (('rulepack-manifest.json', self.rules), ('modelpack-manifest.json', self.models)):
            raw = c.encoded(doc); (self.directory / name).write_bytes(raw)
            self.spec['rule_pack_sha256' if name.startswith('rule') else 'model_pack_sha256'] = c.digest(raw)
        (self.directory / 'composition-manifest.json').write_bytes(b'{}')
        self.spec['composition_sha256'] = c.digest(b'{}')
        self.request['selection_plan'] = {'specification': self.spec}
        self.request['selection_sha256'] = c.digest(c.encoded(self.request['selection_plan']))
        (self.directory / 'stdout.json').write_bytes(b'{}')
        result = {'observations': [self.row], 'engine_version': '0.2.0-rc1',
                  'adapter_version': self.spec['adapter_version'], 'image_id': tool.IMAGE}
        self.spec['image_id'] = tool.IMAGE
        # 选择摘要含完整spec，必须在所有字段冻结后计算，不用旧摘要装作同一输入。
        self.request['selection_sha256'] = c.digest(c.encoded(self.request['selection_plan']))
        with patch.object(reader.NativeAdapter, 'parse', return_value=deepcopy(result)):
            return reader.read(self.request, result, {}, {self.entry['path']: self.entry}, self.directory)

    def test_exact_prefix_is_accepted_only_for_exact_hypothesis(self):
        out = self.read()['rows'][0]
        self.assertEqual(out['summary'], a.POSSIBLE_PREFIX + '规则说明')
        self.assertEqual(out['sink_model']['id'], a.POSSIBLE_SINK_MODEL)

    def test_missing_prefix_is_not_accepted(self):
        self.row['summary'] = '规则说明'
        with self.assertRaisesRegex(ValueError, 'RULE_FIELDS'): self.read()

    def test_extra_words_are_not_a_loose_prefix_match(self):
        self.row['summary'] += ' 额外已证实'
        with self.assertRaisesRegex(ValueError, 'RULE_FIELDS'): self.read()

    def test_double_prefix_is_rejected(self):
        self.row['summary'] = a.POSSIBLE_PREFIX + self.row['summary']
        with self.assertRaisesRegex(ValueError, 'RULE_FIELDS'): self.read()

    def test_reason_must_have_exact_same_prefix(self):
        self.row['reason'] = '规则依据'
        with self.assertRaisesRegex(ValueError, 'RULE_FIELDS'): self.read()

    def test_other_rule_fields_remain_strict(self):
        for field in ('repair', 'severity', 'cwe'):
            with self.subTest(field=field):
                old = self.row[field]; self.row[field] = 'changed'
                with self.assertRaisesRegex(ValueError, 'RULE_FIELDS'): self.read()
                self.row[field] = old

    def test_ordinary_candidate_cannot_borrow_possible_prefix(self):
        self.row['sink_model'] = {'id': 'ordinary.sql', 'target': 'sequelize.instance.query'}
        self.models['models'][0]['id'] = 'ordinary.sql'
        with self.assertRaisesRegex(ValueError, 'RULE_FIELDS'): self.read()

    def test_ordinary_old_row_stays_exact(self):
        self.spec['rule_pack'] = 'e-development-mechanisms/0.2.2-rc1'
        self.row['sink_model'] = {'id': 'ordinary.sql', 'target': 'sequelize.instance.query'}
        self.models['models'][0]['id'] = 'ordinary.sql'
        self.row.update(summary='规则说明', reason='规则依据')
        self.assertEqual(self.read()['rows'][0]['summary'], '规则说明')

    def test_list_summary_exposes_exact_sink_model_without_mutating_original(self):
        occurrence = {'id': 'fo-pure', 'task_id': 'task-pure', 'created_at': '2026-11-07',
                      'summary': self.row['summary'], 'sink_model': deepcopy(self.row['sink_model'])}
        output = Findings.summary('fi-pure', [occurrence])
        self.assertEqual(output['sink_model'], self.row['sink_model'])
        output['sink_model']['id'] = 'changed'
        self.assertEqual(occurrence['sink_model']['id'], a.POSSIBLE_SINK_MODEL)

    def test_old_osv_row_has_no_invented_sink_model(self):
        output = Findings.summary('fi-pure', [{'id': 'fo-pure', 'task_id': 'task-pure', 'summary': '公告'}])
        self.assertIsNone(output['sink_model'])


class ProfileIdentityTests(unittest.TestCase):
    """只核已封存常量和拒绝入口；导入/静态身份不是运行或效果准入。"""
    def test_three_profiles_have_exact_separate_packages(self):
        expected = {'e0015-i3': '0.2.3-rc1', 'e0015-i3-compat14': '0.2.2-rc1',
                    'e0015-i3-compat13': '0.2.1-rc1'}
        for revision, version in expected.items():
            with self.subTest(revision=revision):
                item = candidate.profile(revision)
                self.assertEqual(item.pack, 'e-development-mechanisms/' + version)
                self.assertEqual(item.worker, 'tools/native_i3_v4/worker.py')
                self.assertEqual(item.adapter, 'native-i3-adapter/0.1.0-rc1')

    def test_three_profiles_pin_actual_parent_and_e_increment(self):
        for revision in ('e0015-i3', 'e0015-i3-compat14', 'e0015-i3-compat13'):
            with self.subTest(revision=revision):
                item = candidate.profile(revision)
                self.assertEqual(item.parent, '6b5b73969264f3e9baa2a65d590385100af8a2144b457d7f9212e3214e5b50e2')
                self.assertEqual(item.increment_manifest, '89b387804d8d5ce7b2c7e0e7bc63773d37444ffb4c8738fdc92836d34dd6699f')
                self.assertEqual(item.increment_archive, 'f4d70e5422293fd2c3ba2498dd7c9247c3341f85777422a4841c20515960e538')

    def test_legacy_profile_is_not_repointed(self):
        item = candidate.profile('e0014-i3')
        self.assertEqual(item.worker, 'tools/native_i3_v3/worker.py')
        self.assertEqual(item.increment_manifest, '488f63a1f92c524234072f3722953d99064f4d04dfcfc6a79d495c86c90a5aeb')

    def test_unknown_latest_alias_is_not_approved(self):
        with self.assertRaisesRegex(ValueError, 'REVISION_UNKNOWN'):
            candidate.profile('e0015-latest')

    def test_same_revision_with_forged_increment_is_not_approved(self):
        from dataclasses import replace
        forged = replace(candidate.profile('e0015-i3'), increment_manifest='0' * 64)
        with self.assertRaisesRegex(ValueError, 'PROFILE_NOT_APPROVED'):
            candidate.validate_candidate_descriptor(ROOT, {}, forged)


class RecordedResult(unittest.TextTestResult):
    """JUnit保留真实具名方法，不用虚构的通过编号代替实际发现清单。"""
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.method_names = []

    def startTest(self, test):
        self.method_names.append(test.id())
        super().startTest(test)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence-dir')
    args = parser.parse_args()
    stream = io.StringIO(); started = time.monotonic()
    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(stream=stream, verbosity=2, resultclass=RecordedResult).run(suite)
    output = stream.getvalue(); print(output, end='')
    if args.evidence_dir:
        destination = Path(args.evidence_dir)
        destination.mkdir(parents=True, exist_ok=False)
        (destination / 'python.log').write_text(output, encoding='utf-8')
        xml = Element('testsuite', name='d142-platform-pure', tests=str(result.testsRun),
                      failures=str(len(result.failures)), errors=str(len(result.errors)),
                      time=str(time.monotonic() - started))
        failed = {case.id(): trace for case, trace in [*result.failures, *result.errors]}
        for name in result.method_names:
            case = SubElement(xml, 'testcase', name=name)
            if name in failed: SubElement(case, 'failure').text = failed[name]
        ElementTree(xml).write(destination / 'junit.xml', encoding='utf-8', xml_declaration=True)
        (destination / 'result.json').write_text(json.dumps({'schema': 'd142-platform-pure/1',
            'tests_run': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),
            'passed': result.wasSuccessful(), 'native_execution': False, 'target_execution': False,
            'model_calls': 0}, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    sys.exit(0 if result.wasSuccessful() else 1)
