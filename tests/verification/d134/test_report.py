"""良性工程原件构造；不执行scanner、项目或容器，也不接触新保留资料。"""
import base64
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from engine_protocol.project import bundle
from engine_protocol.rules import RuleJob
from product_console.security import contracts as c, native_container
from product_console.security.docker_cli import ENDPOINT, CREDENTIAL_POLICY, anonymous_config_bytes
from product_console.security.native_adapter import NativeAdapter, DESCRIPTOR
from product_console.security.native_tool import IMAGE
from product_console.security.windows_job import DOCKER_PROFILE
from verification.d134 import report


class BenignFixture:
    """手写固定协议，源码只有常量赋值；假管理记录只能验证读器，不能充当真实引擎成绩。"""
    def __init__(self, root):
        self.root, self.directory = root, root / 'job-output'
        self.raw_source = b'alpha = 1\nbeta = 2\ngamma = 3\n'
        self.entry = {'path': 'sample.py', 'bytes': len(self.raw_source),
                      'sha256': c.digest(self.raw_source), 'language': 'python'}
        self.write(root / 'private-source/sample.py', self.raw_source)
        source_ref = self.reference(root / 'private-source/sample.py')
        self.project = {'name': 'benign-engineering', 'files': [{**self.entry, 'source_ref': source_ref}]}
        self.methods = {'composition_sha256': '1' * 64, 'rule_pack_sha256': '2' * 64, 'model_pack_sha256': '3' * 64}
        inventory = [{k: self.entry[k] for k in ('path', 'bytes', 'sha256')}]
        self.spec = {**self.methods, 'engine_revision': 'e0012-i3',
            'rule_pack': 'e-development-mechanisms/0.2.0-rc1', 'adapter_version': 'native-i3-adapter/0.1.0-rc1',
            'project_id': 'engineering-project', 'inputs': [self.entry], 'project_inventory': inventory,
            'project_source_sha256': c.digest(c.encoded(inventory)), 'selected_rules': ['native.sql'],
            'unsupported_file_count': 0, 'excluded_count': 0, 'gaps': [],
            'composition_path': 'composition', 'image_id': IMAGE, 'worker_path': 'tools/native_i3_v1/worker.py'}
        self.request = {'id': 'st-' + '4' * 32, 'workspace': 'engineering',
            'snapshot': {'id': 'd134-source-' + '5' * 32}, 'specification': self.spec,
            'plan_sha256': '6' * 64, 'source_identity_kind': 'non_platform_source_identity', 'platform_registered': False}
        self.job = {'schema': 'se.rule_job/1', 'task_id': self.request['id'], 'workspace': 'engineering',
            'snapshot_id': self.request['snapshot']['id'], 'project_id': self.spec['project_id'], 'files': [self.entry],
            **self.methods, 'selected_rules': ['native.sql'], 'source_execution': False}
        self.dataset = {'schema': 'security-engine-evaluation-dataset/1', 'workspace': 'engineering',
            'id': 'benign-d134-reader-fixture', 'name': 'benign engineering fixture, not real upstream truth',
            'files': [{**self.entry, 'content_base64': base64.b64encode(self.raw_source).decode(),
                'origin': {'url': 'https://example.invalid/fixture/blob/' + 'a' * 40 + '/sample.py',
                           'revision': 'a' * 40, 'license': 'engineering-only'}}],
            'cases': [self.case('positive', 1), self.case('normal', 2)],
            'separation': {'purpose': 'holdout', 'used_for_development': False,
                           'declaration': 'Synthetic protocol-reader fixture only, never an actual independent grade.'}}
        self.rule_result = {'schema': 'se.rule_result/1', 'engine': 'native-sast',
            'engine_version': DESCRIPTOR.version, 'rule_stage_version': '0.2.0-rc1',
            'task_id': self.request['id'], 'workspace': 'engineering', 'snapshot_id': self.job['snapshot_id'],
            'source_execution': False, 'security_confirmation': False, **self.methods,
            'selected_rules': ['native.sql'], 'analysis_state': 'complete', 'control_stop': None,
            'observations': [], 'observation_count': 0, 'coverage': [{**self.entry, 'state': 'complete', 'reasons': []}],
            'tool_errors': [], 'diagnostics': [], 'model_activations': [], 'sanitizer_suppressed_path_count': 0,
            'gaps': [], 'limits': {'file_ms': 5000}, 'elapsed_ms': 0}
        self.analysis = {'schema': 'se.project_analysis/1', 'version': '0.1.0-rc1',
            'task_id': self.request['id'], 'workspace': 'engineering', 'project_id': self.spec['project_id'],
            'snapshot_id': self.job['snapshot_id'], 'input_sha256': self.spec['project_source_sha256'], **self.methods,
            'source_execution': False, 'model_calls': 0, 'dispatch_allowed': False, 'processing_state': 'complete',
            'files': [{**self.entry, 'state': 'complete', 'module_id': None, 'reasons': []}],
            'functions': [], 'imports': [], 'calls': [], 'gaps': [], 'contexts': [],
            'plans': [{'family': 'family-' + str(i), 'title': 'benign fixture', 'rule_ids': ['native.sql'] if i == 0 else [],
                'api_calls': [], 'status': 'applicable' if i == 0 else 'not_observed', 'reason': 'engineering-only',
                'conditions': [], 'expected_basis': 'synthetic reader input', 'method': 'native static',
                'execution': 'scheduled_native' if i == 0 else 'not_scheduled', 'coverage_unit': 'file'} for i in range(9)],
            'execution_rules': ['native.sql'], 'coverage': {'input_files': 1, 'supported_files': 1,
                'total_functions': 0, 'total_calls': 0, 'total_gaps': 0, 'truncated': []}, 'limitations': []}
        self.receipt = {'schema': 'security-native-container-receipt/v1', 'task_id': self.request['id'],
            'request_sha256': '', 'container': {'id': '7' * 64}, 'create_intent': True,
            'container_exit_observed': True, 'container_removed': True, 'helpers_exit_confirmed': True,
            'exit_confirmed': True, 'cleanup_state': 'released_evidence_retained', 'exit_code': 0,
            'error': None, 'stop_reason': None, 'capture_complete': True, 'evidence_deleted': False}
        self.stderr = b'benign protocol-reader engineering stderr\n'
        self.save()

    @staticmethod
    def case(expected, line):
        return {'id': 'case-' + str(line), 'path': 'sample.py', 'mechanism': 'native.sql',
            'start_line': line, 'end_line': line, 'expected': expected,
            'oracle': {'kind': 'upstream_expected', 'reference': 'synthetic-engineering-only',
                       'explanation': 'Handwritten benign reader fixture, not a real upstream conclusion.'}}

    def write(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(value if type(value) is bytes else c.encoded(value))

    def reference(self, path):
        raw = path.read_bytes()
        return {'path': path.relative_to(self.root).as_posix(), 'bytes': len(raw), 'sha256': c.digest(raw)}

    def candidate(self, line=1):
        offset = 0 if line == 1 else self.raw_source.index(b'beta')
        span = {'schema': 'se.source_span/1', 'protocol_version': '1.0.0-rc1', 'workspace_id': 'engineering',
                'project_id': self.spec['project_id'], 'snapshot_id': self.job['snapshot_id'], 'path': 'sample.py',
                'file_sha256': self.entry['sha256'], 'start_byte': offset, 'end_byte': offset + 4,
                'start_line': line, 'end_line': line, 'start_column_byte': 0, 'end_column_byte': 4}
        point = {'path': 'sample.py', 'bytes': self.entry['bytes'], 'sha256': self.entry['sha256'], 'span': span,
                 'start': {'line': line, 'col': 1, 'offset': offset},
                 'end': {'line': line, 'col': 5, 'offset': offset + 4}}
        identity = {'rule': 'native.sql', 'path': 'sample.py', 'source_sha256': self.entry['sha256'],
                    'start': point['start'], 'end': point['end'], 'source_token': None,
                    'rule_pack_sha256': self.methods['rule_pack_sha256'], 'model_pack_sha256': self.methods['model_pack_sha256']}
        fingerprint = c.digest(c.encoded(identity))
        return {'schema': 'se.rule_candidate/1', 'id': 'candidate.' + fingerprint, 'fingerprint': fingerprint,
                'source_token': None, 'rule_id': 'native.sql', 'cwe': 'engineering-only',
                'summary': 'benign reader fixture', 'reason': 'synthetic observation, never detected by a scanner',
                'repair': 'not applicable to constant assignment fixture', 'severity': 'low',
                'source': {k: self.entry[k] for k in ('path', 'bytes', 'sha256')},
                'start': point['start'], 'end': point['end'], 'sink_location': point, 'input_location': None,
                'source_model': None, 'sink_model': None, 'conditions': [],
                'evidence': {'format': 'native-static-path/v1', 'paths': [], 'gaps': [],
                             'state': 'model_supported_static', 'runtime_trace': False, 'security_confirmation': False},
                'classification': 'candidate_only', 'review_required': True, 'workspace': 'engineering',
                'snapshot_id': self.job['snapshot_id'], 'rule_pack_sha256': self.methods['rule_pack_sha256'],
                'model_pack_sha256': self.methods['model_pack_sha256']}

    def save(self):
        self.rule_result['observation_count'] = len(self.rule_result['observations'])
        self.analysis['coverage']['total_gaps'] = len(self.analysis['gaps'])
        self.analysis['id'] = 'analysis.' + c.digest(c.encoded({k: v for k, v in self.analysis.items() if k != 'id'}))
        wire = bundle(self.rule_result, self.analysis)
        self.stdout = c.encoded(wire)
        self.write(self.directory / 'request.json', self.request)
        self.write(self.directory / 'job/job.json', self.job)
        self.write(self.directory / 'job/source/sample.py', self.raw_source)
        self.write(self.directory / 'stdout.json', self.stdout)
        self.write(self.directory / 'stderr.log', self.stderr)
        parsed = NativeAdapter().parse({'stdout': self.stdout, 'request': self.request, 'reader': lambda _: self.raw_source})
        self.write(self.directory / 'normalized.json', parsed)
        self.write(self.directory / 'project-analysis.json', self.analysis)
        self.receipt['request_sha256'] = c.digest(c.encoded(self.request))
        self.write(self.directory / 'container-receipt.json', self.receipt)
        self.write(self.root / 'private-dataset.json', self.dataset)
        self.project['dataset_ref'] = self.reference(self.root / 'private-dataset.json')
        cid = self.receipt['container']['id']
        definitions = [(native_container.arguments(self.request, self.directory, self.root / 'composition'), (cid + '\n').encode(), b''),
            (['container', 'start', '--attach', cid], self.stdout, self.stderr),
            (['container', 'rm', cid], (cid + '\n').encode(), b''),
            (['container', 'ls', '--all', '--no-trunc', '--filter', 'id=' + cid, '--format', '{{.ID}}'], b'', b'')]
        self.commands = []
        for ordinal, (args, stdout, stderr) in enumerate(definitions):
            stem = 'engineering-' + str(ordinal)
            intent = {'arguments': args, 'endpoint': ENDPOINT, 'launch_intent': True,
                      'job_profile': DOCKER_PROFILE, 'credential_policy': CREDENTIAL_POLICY,
                      'expected_private_config_sha256': c.digest(anonymous_config_bytes())}
            row = {**intent, 'process': {'pid': 100 + ordinal, 'create_time': 1.0},
                   'exit_code': 0, 'helper_exit_confirmed': True, 'job_active_processes': 0,
                   'capture_complete': True, 'output_truncated': False, 'interrupted': None, 'error': None,
                   'stdout': {'path': stem + '.stdout.log', 'bytes': len(stdout), 'sha256': c.digest(stdout)},
                   'stderr': {'path': stem + '.stderr.log', 'bytes': len(stderr), 'sha256': c.digest(stderr)}}
            self.write(self.directory / 'management' / (stem + '.intent.json'), intent)
            self.write(self.directory / 'management' / (stem + '.json'), row)
            self.write(self.directory / 'management' / (stem + '.stdout.log'), stdout)
            self.write(self.directory / 'management' / (stem + '.stderr.log'), stderr)
            self.commands.append(row)
        self.write(self.directory / 'management-index.json', {'commands': self.commands, 'unknown_helper': False})

    def resave_receipt(self):
        self.write(self.directory / 'container-receipt.json', self.receipt)

    def resave_command(self, ordinal):
        row = self.commands[ordinal]
        self.write(self.directory / 'management' / ('engineering-' + str(ordinal) + '.json'), row)
        self.write(self.directory / 'management-index.json', {'commands': self.commands, 'unknown_helper': False})


class ReportEngineering(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='d134-benign-report-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.root_patch = patch.object(report, 'ROOT', self.root); self.root_patch.start()
        self.addCleanup(self.root_patch.stop)
        self.fixture = BenignFixture(self.root)

    def compare(self):
        return report.compare_project(self.fixture.directory, self.fixture.project, 'engineering')

    def reject(self):
        with self.assertRaises((ValueError, c.StoreError, OSError)):
            self.compare()

    def test_actual_public_protocol_and_adapter_control_without_execution(self):
        RuleJob.parse(self.fixture.job)
        with patch.object(native_container, 'execute', side_effect=AssertionError('must not execute')) as launch:
            result = self.compare()
        launch.assert_not_called()
        self.assertTrue(result['evidence_verified'])
        self.assertEqual(result['helper_records_verified'], 4)
        self.assertEqual(result['cases'][0]['outcome'], 'not_reported_expected')
        self.assertEqual(result['cases'][1]['outcome'], 'normal_without_candidate')
        self.assertFalse(result['metrics']['eligible']); self.assertIsNone(result['metrics']['precision'])
        self.assertFalse(result['platform_import']); self.assertFalse(result['production_admission'])
        self.assertIn('trusted_review_missing', result['qualification']['blockers'])

    def test_model_supported_candidate_keeps_precise_reference(self):
        self.fixture.rule_result['observations'] = [self.fixture.candidate()]; self.fixture.save()
        result = self.compare(); row = result['cases'][0]
        self.assertEqual(row['outcome'], 'reported_expected')
        self.assertTrue(row['candidate_observed'])
        self.assertIn('/observations/0', [r['pointer'] for r in row['evidence']])
        self.assertFalse(row['security_confirmation']); self.assertIsNone(result['metrics']['recall'])

    def test_no_candidate_never_outputs_project_safe(self):
        result = self.compare()
        self.assertIn('无候选不证明项目安全', result['notice'])
        self.assertNotIn('safe', result)

    def test_candidate_on_normal_retains_review_description(self):
        self.fixture.rule_result['observations'] = [self.fixture.candidate(2)]; self.fixture.save()
        self.assertEqual(self.compare()['cases'][1]['outcome'], 'normal_with_candidate')

    def test_operator_pending_is_unknown_even_on_matching_candidate(self):
        self.fixture.dataset['cases'][0]['oracle']['kind'] = 'operator_review_required'
        self.fixture.rule_result['observations'] = [self.fixture.candidate()]; self.fixture.save()
        row = self.compare()['cases'][0]
        self.assertEqual(row['outcome'], 'unknown'); self.assertTrue(row['candidate_observed'])

    def test_partial_candidate_cannot_be_complete_match(self):
        candidate = self.fixture.candidate(); candidate['evidence']['state'] = 'partial_static'
        self.fixture.rule_result['observations'] = [candidate]; self.fixture.save()
        self.assertEqual(self.compare()['cases'][0]['outcome'], 'unknown')

    def test_candidate_gap_cannot_be_complete_match(self):
        candidate = self.fixture.candidate(); candidate['evidence']['gaps'] = ['engineering-unknown']
        self.fixture.rule_result['observations'] = [candidate]; self.fixture.save()
        self.assertEqual(self.compare()['cases'][0]['outcome'], 'unknown')

    def test_global_project_gap_prevents_normal_and_positive_verdict(self):
        self.fixture.analysis['gaps'] = [{'id': 'gap-control', 'kind': 'engineering', 'path': 'sample.py',
            'span': None, 'function_id': None, 'call_id': None, 'reason': 'unknown engineering relation',
            'impact': 'closure not established', 'next_step': 'review'}]
        self.fixture.save(); result = self.compare()
        self.assertEqual(result['counts'], {'unknown': 2}); self.assertFalse(result['evaluation_complete'])

    def test_partial_file_prevents_normal_and_positive_verdict(self):
        self.fixture.rule_result['analysis_state'] = 'partial'
        self.fixture.rule_result['coverage'][0].update(state='partial', reasons=['engineering-unknown'])
        self.fixture.analysis['processing_state'] = 'partial'; self.fixture.save()
        self.assertEqual(self.compare()['counts'], {'unknown': 2})

    def test_source_reasons_prevent_complete_normal(self):
        self.fixture.rule_result['coverage'][0]['reasons'] = ['unknown']; self.fixture.save()
        self.assertEqual(self.compare()['counts'], {'unknown': 2})

    def test_rule_not_selected_stays_unknown(self):
        self.fixture.dataset['cases'][0]['mechanism'] = 'native.ssrf'; self.fixture.save()
        self.assertIn('rule_not_selected', self.compare()['cases'][0]['reasons'])

    def test_wrong_source_ref_digest_rejected(self):
        self.fixture.project['files'][0]['source_ref']['sha256'] = '9' * 64; self.reject()

    def test_changed_job_source_bytes_rejected(self):
        self.fixture.write(self.fixture.directory / 'job/source/sample.py', self.fixture.raw_source.replace(b'1', b'9'))
        self.reject()

    def test_wrong_dataset_digest_rejected(self):
        self.fixture.project['dataset_ref']['sha256'] = '9' * 64; self.reject()

    def test_wrong_dataset_scope_rejected(self):
        self.fixture.dataset['workspace'] = 'foreign'; self.fixture.save(); self.reject()

    def test_source_identity_is_not_platform_registration(self):
        self.fixture.request['platform_registered'] = True; self.fixture.save(); self.reject()

    def test_fake_committed_state_rejected(self):
        self.fixture.request['index_state'] = 'committed'; self.fixture.save(); self.reject()

    def test_unknown_source_role_rejected(self):
        self.fixture.request['source_identity_kind'] = 'browser-upload'; self.fixture.save(); self.reject()

    def test_wrong_job_method_rejected(self):
        self.fixture.job['composition_sha256'] = '9' * 64; self.fixture.save(); self.reject()

    def test_wrong_job_source_set_rejected(self):
        self.fixture.job['files'] = []; self.fixture.write(self.fixture.directory / 'job/job.json', self.fixture.job)
        self.reject()

    def test_normalized_original_not_trusted(self):
        path = self.fixture.directory / 'normalized.json'; value = self.compare()
        parsed = __import__('json').loads(path.read_bytes()); parsed['observation_count'] = 99
        self.fixture.write(path, parsed); self.reject()

    def test_project_analysis_original_not_trusted(self):
        analysis = deepcopy(self.fixture.analysis); analysis['model_calls'] = 1
        self.fixture.write(self.fixture.directory / 'project-analysis.json', analysis); self.reject()

    def test_receipt_exit_flags_are_strict_booleans(self):
        self.fixture.receipt['helpers_exit_confirmed'] = 1; self.fixture.resave_receipt(); self.reject()

    def test_receipt_nonzero_exit_not_accepted(self):
        self.fixture.receipt['exit_code'] = 1; self.fixture.resave_receipt(); self.reject()

    def test_receipt_false_as_zero_exit_not_accepted(self):
        self.fixture.receipt['exit_code'] = False; self.fixture.resave_receipt(); self.reject()

    def test_receipt_wrong_request_not_accepted(self):
        self.fixture.receipt['request_sha256'] = '9' * 64; self.fixture.resave_receipt(); self.reject()

    def test_empty_management_is_not_execution(self):
        self.fixture.write(self.fixture.directory / 'management-index.json', {'commands': [], 'unknown_helper': False})
        self.reject()

    def test_helper_unconfirmed_not_execution(self):
        self.fixture.commands[0]['helper_exit_confirmed'] = False; self.fixture.resave_command(0); self.reject()

    def test_helper_output_corruption_rejected(self):
        self.fixture.write(self.fixture.directory / 'management/engineering-1.stdout.log', b'changed')
        self.reject()

    def test_unindexed_helper_intent_is_retained_responsibility(self):
        self.fixture.write(self.fixture.directory / 'management/extra.intent.json', {'arguments': ['engineering-only']})
        self.reject()

    def test_incomplete_lifecycle_not_accepted(self):
        self.fixture.commands[2]['arguments'] = ['container', 'inspect', '7' * 64]
        self.fixture.write(self.fixture.directory / 'management/engineering-2.intent.json', {
            k: self.fixture.commands[2][k] for k in ('arguments', 'endpoint', 'launch_intent', 'job_profile',
            'credential_policy', 'expected_private_config_sha256')})
        self.fixture.resave_command(2); self.reject()

    def test_container_still_listed_not_absent(self):
        raw = ('7' * 64 + '\n').encode(); row = self.fixture.commands[3]
        row['stdout'].update(bytes=len(raw), sha256=c.digest(raw))
        self.fixture.write(self.fixture.directory / 'management/engineering-3.stdout.log', raw)
        self.fixture.resave_command(3); self.reject()

    def test_management_index_unknown_not_closed(self):
        self.fixture.write(self.fixture.directory / 'management-index.json', {'commands': self.fixture.commands, 'unknown_helper': True})
        self.reject()

    def test_extra_unlabelled_candidate_retained(self):
        self.fixture.rule_result['observations'] = [self.fixture.candidate(2)]
        self.fixture.dataset['cases'] = [self.fixture.dataset['cases'][0]]; self.fixture.save()
        self.assertEqual(len(self.compare()['unlabelled_candidate_ids']), 1)

    def test_source_ref_path_traversal_rejected(self):
        self.fixture.project['files'][0]['source_ref']['path'] = '../not-approved.py'; self.reject()

    def test_no_model_or_runtime_confirmation_field_is_promoted(self):
        result = self.compare()
        self.assertEqual(result['model_calls'], 0); self.assertFalse(result['source_execution'])
        self.assertFalse(result['metrics']['eligible']); self.assertFalse(result['platform_import'])

    def test_file_deadline_cannot_be_relaxed(self):
        self.fixture.rule_result['limits']['file_ms'] = 5001; self.fixture.save(); self.reject()

    def test_boolean_file_deadline_is_not_an_integer(self):
        self.fixture.rule_result['limits']['file_ms'] = True; self.fixture.save(); self.reject()

    def test_missing_coverage_is_invalid_evidence_not_empty_safe_result(self):
        self.fixture.rule_result['coverage'] = []
        # 故意绕过fixture保存时的生产校验，生成真实无覆盖坏原件交读器拒绝。
        self.fixture.write(self.fixture.directory / 'stdout.json', {
            'schema': 'se.project_analysis_bundle/1', 'rule_result': self.fixture.rule_result,
            'project_analysis': self.fixture.analysis})
        self.reject()
