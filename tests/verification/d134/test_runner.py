"""D134执行接线的本机纯工程用例；协议替身不代表真实Docker或项目效果通过。"""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from verification.d134 import runner as r


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='d134-runner-unit-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.home = self.root / 'runtime/d134'; self.home.mkdir(parents=True)
        self.addCleanup(patch.stopall)
        patch.object(r, 'ROOT', self.root).start(); patch.object(r, 'HOME', self.home).start()
        self.rules = {'schema': 'se.rule_pack/1', 'id': 'e-development-mechanisms',
                      'version': '0.2.0-rc1', 'license': 'CC0-1.0', 'rules': [{'id': 'native.sql'}]}
        self.install = {'schema': 'security-native-installation/v1', 'revision': r.REVISION,
            'composition_sha256': '1' * 64, 'rule_pack_sha256': r.digest(self.rules),
            'model_pack_sha256': '3' * 64, 'image_id': r.IMAGE, 'docker_sha256': '4' * 64,
            'composition_path': 'composition', 'worker_path': 'tools/native_i3_v1/worker.py',
            'rule_pack': 'e-development-mechanisms/0.2.0-rc1',
            'adapter_version': 'native-i3-adapter/0.1.0-rc1', 'rule_stage_version': '0.2.0-rc1',
            'admission': 'engineering_only', 'engineering_workspaces': [r.WORKSPACE],
            'production_admission': False}
        self.projects = []
        for name, suffix, language in (('python-control', '.py', 'python'), ('javascript-control', '.js', 'javascript')):
            path = self.root / ('input-' + name + suffix); body = b'value = 1\n'; path.write_bytes(body)
            self.projects.append({'name': name, 'files': [{'path': 'module' + suffix, 'bytes': len(body),
                'sha256': r.c.digest(body), 'language': language, 'source_ref': r.ref(path)}]})
        method = self.root / 'method.json'; method.write_bytes(r.c.encoded(self.install))
        self.scope = {'schema': 'd134-independent-scope/1', 'workspace': r.WORKSPACE,
            'primary_revision': r.REVISION, 'projects': self.projects,
            'budget': deepcopy(r.BUDGET), 'method_ref': r.ref(method)}
        self.scope_path = self.home / 'evaluation-scope.json'; self.scope_path.write_bytes(r.c.encoded(self.scope))
        self.directory = self.home / 'run-fixture/projects/python-control'

    def prepare(self):
        return r.prepare_job(self.directory, self.projects[0], self.scope, self.install, self.rules)

    def wire(self, request, job):
        # 只构造良性空候选协议，不调用任何分析器或用真实保留资料当替身。
        raw = {'schema': 'se.rule_result/1', 'engine': 'native-sast', 'engine_version': '0.2.0-rc1',
            'rule_stage_version': '0.2.0-rc1', 'task_id': request['id'], 'workspace': r.WORKSPACE,
            'snapshot_id': job['snapshot_id'], 'source_execution': False, 'security_confirmation': False,
            **{k: job[k] for k in r._SHA_FIELDS}, 'selected_rules': job['selected_rules'],
            'analysis_state': 'complete', 'control_stop': None, 'observations': [], 'observation_count': 0,
            'coverage': [{**entry, 'state': 'complete', 'reasons': []} for entry in job['files']],
            'tool_errors': [], 'diagnostics': [], 'model_activations': [], 'sanitizer_suppressed_path_count': 0,
            'gaps': [], 'limits': {'file_ms': 5000}, 'elapsed_ms': 0.1}
        plans = [{'family': 'engineering-family-' + str(i), 'title': '工程协议',
                  'rule_ids': job['selected_rules'] if i == 0 else [], 'api_calls': [],
                  'status': 'applicable' if i == 0 else 'not_observed', 'reason': '仅工程资料',
                  'conditions': [], 'expected_basis': 'engineering fixture', 'method': 'fixture',
                  'execution': 'scheduled_native' if i == 0 else 'not_scheduled', 'coverage_unit': 'fixture'}
                 for i in range(9)]
        analysis = {'schema': 'se.project_analysis/1', 'version': '0.1.0-rc1',
            'task_id': job['task_id'], 'workspace': job['workspace'], 'project_id': job['project_id'],
            'snapshot_id': job['snapshot_id'], 'input_sha256': request['specification']['project_source_sha256'],
            **{k: job[k] for k in r._SHA_FIELDS}, 'source_execution': False, 'model_calls': 0,
            'dispatch_allowed': False, 'processing_state': 'complete',
            'files': [{**entry, 'state': 'complete', 'module_id': None, 'reasons': []} for entry in job['files']],
            'functions': [], 'imports': [], 'calls': [], 'gaps': [], 'contexts': [], 'plans': plans,
            'execution_rules': job['selected_rules'], 'coverage': {'input_files': len(job['files']),
                'supported_files': len(job['files']), 'total_functions': 0, 'total_calls': 0,
                'total_gaps': 0, 'truncated': []}, 'limitations': ['engineering only']}
        analysis['id'] = 'analysis.' + r.digest(analysis)
        abi = {'schema': 'security-native-i3-abi/1', 'python': [3, 12, 16], 'platform': 'linux',
            'tree_sitter': '0.25.2', 'javascript_grammar': '0.25.0', 'grammar_abi': 15,
            'binding_min_abi': 13, 'binding_max_abi': 15, 'machine': 'x86_64',
            'composition_sha256': self.install['composition_sha256'], 'status': 'passed'}
        return r.c.encoded({'schema': 'se.project_analysis_bundle/1', 'rule_result': raw,
                            'project_analysis': analysis}), b'NATIVE_I3_ABI ' + r.c.encoded(abi) + b'\n'

    @staticmethod
    def command(directory, commands, args, stdout=b'', stderr=b''):
        stem = 'fixture-%04d' % (len(commands) + 1)
        management = directory / 'management'; management.mkdir(parents=True, exist_ok=True)
        value = {'arguments': list(args), 'exit_code': 0, 'helper_exit_confirmed': True,
            'job_active_processes': 0, 'capture_complete': True, 'output_truncated': False,
            'error': None, 'interrupted': None, 'engineering_fixture': True}
        for kind, body in (('stdout', stdout), ('stderr', stderr)):
            path = management / (stem + '.' + kind + '.log'); path.write_bytes(body)
            value[kind] = {'path': path.name, 'bytes': len(body), 'sha256': r.c.digest(body)}
        (management / (stem + '.intent.json')).write_bytes(r.c.encoded({'arguments': list(args)}))
        (management / (stem + '.json')).write_bytes(r.c.encoded(value)); commands.append(value)
        return {**value, 'out': stdout, 'err': stderr}

    def execution(self, directory, request, job):
        stdout, stderr = self.wire(request, job)
        (directory / 'stdout.json').write_bytes(stdout); (directory / 'stderr.log').write_bytes(stderr)
        cid = 'a' * 64
        container = {'id': cid, 'image_id': r.IMAGE, 'name': '/security-native-' + request['id'],
                     'labels': r.native_container.labels(request)}
        inspect = {'Id': cid, 'Image': r.IMAGE, 'Name': container['name'],
                   'Config': {'Labels': container['labels']},
                   'State': {'Running': False, 'Status': 'exited', 'ExitCode': 0}}
        commands = []
        self.command(directory, commands, ['image', 'inspect', r.IMAGE], r.c.encoded([{'Id': r.IMAGE}]))
        self.command(directory, commands, r.native_container.arguments(request, directory,
                     self.root / self.install['composition_path']), (cid + '\n').encode())
        self.command(directory, commands, ['container', 'inspect', cid], r.c.encoded([inspect]))
        self.command(directory, commands, ['container', 'start', '--attach', cid], stdout, stderr)
        self.command(directory, commands, ['container', 'inspect', cid], r.c.encoded([inspect]))
        self.command(directory, commands, ['container', 'rm', cid], (cid + '\n').encode())
        self.command(directory, commands, ['container', 'ls', '--all', '--no-trunc', '--filter',
                     'id=' + cid, '--format', '{{.ID}}'])
        (directory / 'management-index.json').write_bytes(r.c.encoded({'commands': commands, 'unknown_helper': False}))
        receipt = {'schema': 'security-native-container-receipt/v1', 'task_id': request['id'],
            'request_sha256': r.digest(request), 'container': container, 'create_intent': True,
            'container_exit_observed': True, 'container_removed': True, 'helpers_exit_confirmed': True,
            'exit_confirmed': True, 'cleanup_state': 'released_evidence_retained', 'exit_code': 0,
            'error': None, 'stop_reason': None, 'capture_complete': True, 'evidence_deleted': False}
        (directory / 'container-receipt.json').write_bytes(r.c.encoded(receipt))
        return receipt

    def completed(self):
        request, job = self.prepare(); self.execution(self.directory, request, job)
        r.put(self.directory / 'launch-intent.json', {'scope_sha256': r.digest(self.scope),
            'task_id': request['id'], 'request_ref': r.ref(self.directory / 'request.json')})
        observed = r.validate_project(self.directory, self.projects[0], self.scope, request, job, self.install)
        r.put(self.directory / 'execution-result.json', observed)
        return request, job, observed

    def mock_run_dependencies(self, *, ready=True):
        test = self
        class FakeHealth:
            def __init__(self, root, directory, *_):
                self.directory = Path(directory); self.index = []; self.unknown = False
            def command(self, args, **kwargs):
                body = r.c.encoded({'OSType': 'linux', 'MemTotal': 2147483648}) if args[0] == 'info' else r.c.encoded([{'Id': r.IMAGE}])
                return test.command(self.directory, self.index, args, body)
            require = staticmethod(r.DockerCommands.require)
        patch.object(r, 'checked_method', return_value=(self.install, self.root / 'composition', self.rules, {})).start()
        patch.object(r.Meter, 'cli_class', return_value=FakeHealth).start()
        patch.object(r, 'gate', return_value={'state': 'ready' if ready else 'blocked_disk_C'}).start()
        def execute(root, directory, composition, request, **kwargs):
            job = r.strict_json(r.read(directory / 'job/job.json'))
            return self.execution(directory, request, job)
        return patch.object(r.native_container, 'execute', side_effect=execute).start()

    def test_prepare_uses_real_rule_job_and_exact_inventory(self):
        request, job = self.prepare()
        self.assertEqual(r.RuleJob.parse(job).task_id, request['id'])
        self.assertTrue(job['snapshot_id'].startswith('d134-source-'))
        self.assertFalse(request['platform_registered'])
        self.assertEqual(request['source_identity_kind'], 'non_platform_source_identity')
        inventory = r.strict_json(r.read(self.directory / 'job/inventory.json'))
        self.assertEqual(inventory['source_sha256'], r.digest(inventory['files']))
        self.assertNotIn('committed', json.dumps(request))
        self.assertFalse((self.directory / 'expected.json').exists())

    def test_zero_byte_dependency_not_given_fake_line(self):
        row = self.projects[0]['files'][0]; p = self.root / row['source_ref']['path']; p.write_bytes(b'')
        row.update(bytes=0, sha256=r.c.digest(b''), source_ref=r.ref(p))
        _, job = self.prepare()
        self.assertEqual(job['files'][0]['bytes'], 0)
        self.assertNotIn('line', job['files'][0])

    def test_bom_crlf_original_bytes_preserved(self):
        body = b'\xef\xbb\xbfvalue = 1\r\n'
        row = self.projects[0]['files'][0]; p = self.root / row['source_ref']['path']; p.write_bytes(body)
        row.update(bytes=len(body), sha256=r.c.digest(body), source_ref=r.ref(p))
        self.prepare(); self.assertEqual((self.directory / 'job/source/module.py').read_bytes(), body)

    def test_changed_source_sha_rejected_before_job_creation(self):
        (self.root / self.projects[0]['files'][0]['source_ref']['path']).write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'REFERENCE_CHANGED'):
            self.prepare()
        self.assertFalse(self.directory.exists())

    def test_duplicate_source_casefold_rejected(self):
        row = deepcopy(self.projects[0]['files'][0]); row['path'] = 'MODULE.PY'; self.projects[0]['files'].append(row)
        with self.assertRaisesRegex(ValueError, 'SOURCE_IDENTITY'):
            self.prepare()

    def test_source_path_escape_rejected(self):
        self.projects[0]['files'][0]['path'] = '../outside.py'
        with self.assertRaises(Exception):
            self.prepare()

    def test_source_language_mismatch_rejected(self):
        self.projects[0]['files'][0]['language'] = 'javascript'
        with self.assertRaisesRegex(ValueError, 'SOURCE_LANGUAGE'):
            self.prepare()

    def test_selected_source_limit_rejected(self):
        self.projects[0]['files'] *= 33
        with self.assertRaisesRegex(ValueError, 'PROJECT_FILES'):
            self.prepare()

    def test_unknown_workspace_rejected_not_silently_replaced(self):
        self.scope['workspace'] = 'foreign'
        with self.assertRaisesRegex(ValueError, 'SCOPE_METHOD_OR_WORKSPACE'):
            self.prepare()

    def test_changed_revision_rejected(self):
        self.scope['primary_revision'] = 'e0008-i3'
        with self.assertRaisesRegex(ValueError, 'SCOPE_METHOD_OR_WORKSPACE'):
            self.prepare()

    def test_budget_boolean_or_float_cannot_impersonate_integer(self):
        for value in (True, 80.0):
            with self.subTest(value=value):
                self.scope['budget']['docker_commands_maximum'] = value
                with self.assertRaisesRegex(ValueError, 'BUDGET_CHANGED'):
                    r.validate_scope(self.scope)

    def test_rule_pack_sha_changed_rejected(self):
        self.rules['license'] = 'changed'
        with self.assertRaisesRegex(ValueError, 'RULE_PACK_CHANGED'):
            self.prepare()

    def test_job_existing_directory_not_overwritten(self):
        self.prepare()
        with self.assertRaises(FileExistsError):
            self.prepare()

    def test_method_ref_checked_against_current_candidate(self):
        with patch.object(r, 'load', return_value=(self.install, self.root, self.rules, {})):
            self.assertEqual(r.checked_method(self.scope)[0], self.install)
            self.install['worker_path'] = 'changed.py'
            with self.assertRaisesRegex(ValueError, 'METHOD_REFERENCE_CHANGED'):
                r.checked_method(self.scope)

    def test_valid_production_protocol_normalized_without_platform_state(self):
        _, _, observed = self.completed()
        self.assertTrue(observed['passed']); self.assertFalse(observed['accuracy_evaluated'])
        self.assertEqual(observed['directory'], str(self.directory.resolve()))
        self.assertTrue(observed['resource_proof']['released'])
        self.assertEqual(set(observed['evidence_refs']), {'request.json', 'job/job.json', 'job/inventory.json',
            'stdout.json', 'stderr.log', 'container-receipt.json', 'management-index.json', 'normalized.json',
            'raw.json', 'project-analysis.json', 'abi.json'})
        normalized = r.strict_json(r.read(self.directory / 'normalized.json'))
        self.assertNotIn('index_state', normalized)
        self.assertEqual(normalized['project_analysis']['model_calls'], 0)

    def test_actual_abi_wrong_composition_rejected(self):
        request, job = self.prepare(); self.execution(self.directory, request, job)
        p = self.directory / 'stderr.log'; p.write_bytes(p.read_bytes().replace(b'1' * 64, b'2' * 64))
        with self.assertRaises(ValueError):
            r.validate_project(self.directory, self.projects[0], self.scope, request, job, self.install)

    def test_raw_coverage_changed_source_not_normalized(self):
        request, job = self.prepare(); self.execution(self.directory, request, job)
        p = self.directory / 'stdout.json'; wire = r.strict_json(r.read(p))
        wire['rule_result']['coverage'][0]['sha256'] = '0' * 64; p.write_bytes(r.c.encoded(wire))
        with self.assertRaisesRegex(ValueError, 'NATIVE_COVERAGE_SOURCE'):
            r.validate_project(self.directory, self.projects[0], self.scope, request, job, self.install)

    def test_copied_source_changed_rejected(self):
        request, job = self.prepare(); self.execution(self.directory, request, job)
        (self.directory / 'job/source/module.py').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'COPIED_SOURCE_CHANGED'):
            r.validate_project(self.directory, self.projects[0], self.scope, request, job, self.install)

    def test_receipt_with_no_management_originals_is_unknown(self):
        request, job = self.prepare(); self.execution(self.directory, request, job)
        (self.directory / 'management-index.json').unlink()
        self.assertFalse(r.release_proof(self.directory, request)['released'])

    def test_receipt_wrong_request_sha_is_unknown(self):
        request, job = self.prepare(); self.execution(self.directory, request, job)
        p = self.directory / 'container-receipt.json'; receipt = r.strict_json(r.read(p))
        receipt['request_sha256'] = '9' * 64; p.write_bytes(r.c.encoded(receipt))
        self.assertFalse(r.release_proof(self.directory, request)['released'])

    def test_helper_not_exited_keeps_responsibility(self):
        request, job = self.prepare(); self.execution(self.directory, request, job)
        p = self.directory / 'management-index.json'; index = r.strict_json(r.read(p))
        index['commands'][0]['helper_exit_confirmed'] = False; p.write_bytes(r.c.encoded(index))
        self.assertFalse(r.release_proof(self.directory, request)['released'])

    def test_helper_output_digest_changed_rejected(self):
        request, job = self.prepare(); self.execution(self.directory, request, job)
        p = self.directory / 'management/fixture-0001.stdout.log'; p.write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'HELPER_OUTPUT_CHANGED'):
            r.validate_helpers(self.directory, success_required=True)

    def test_missing_helper_intent_rejected(self):
        request, job = self.prepare(); self.execution(self.directory, request, job)
        (self.directory / 'management/fixture-0001.intent.json').unlink()
        with self.assertRaisesRegex(ValueError, 'HELPER_INTENT_COUNT'):
            r.validate_helpers(self.directory, success_required=True)

    def test_capture_must_equal_exact_attach_streams(self):
        request, job = self.prepare(); self.execution(self.directory, request, job)
        (self.directory / 'stdout.json').write_bytes(b'changed')
        receipt = r.strict_json(r.read(self.directory / 'container-receipt.json'))
        with self.assertRaisesRegex(ValueError, 'CAPTURE_BINDING'):
            r.validate_lifecycle(self.directory, request, receipt, complete=True)

    def test_false_removal_flag_unknown(self):
        request, job = self.prepare(); self.execution(self.directory, request, job)
        p = self.directory / 'container-receipt.json'; receipt = r.strict_json(r.read(p))
        receipt['container_removed'] = False; p.write_bytes(r.c.encoded(receipt))
        self.assertFalse(r.release_proof(self.directory, request)['released'])

    def test_missing_absence_query_is_unknown(self):
        request, job = self.prepare(); self.execution(self.directory, request, job)
        p = self.directory / 'management-index.json'; index = r.strict_json(r.read(p))
        index['commands'][-1]['arguments'] = ['container', 'ls', '--filter', 'id=' + 'b' * 64]
        p.write_bytes(r.c.encoded(index))
        with self.assertRaisesRegex(ValueError, 'CONTAINER_ABSENCE_EVIDENCE'):
            r.validate_lifecycle(self.directory, request, r.strict_json(r.read(self.directory / 'container-receipt.json')))

    def test_all_attempt_intents_count_even_without_final_index(self):
        for name in ('run-first', 'run-second'):
            folder = self.home / name / 'projects/x/management'; folder.mkdir(parents=True)
            (folder / 'leftover.intent.json').write_bytes(b'{}')
        self.assertEqual(r.docker_count(), 2)

    def test_hard_budget_and_cleanup_reserve_not_reset(self):
        meter = r.Meter(self.scope)
        with patch.object(r, 'docker_count', return_value=40):
            with self.assertRaisesRegex(ValueError, 'CLEANUP_RESERVE'):
                meter.check(['image', 'inspect', r.IMAGE])
            meter.check(['container', 'rm', 'a' * 64])
        with patch.object(r, 'docker_count', return_value=80), self.assertRaisesRegex(ValueError, 'HARD_LIMIT'):
            meter.check(['container', 'rm', 'a' * 64])

    def test_wall_expiry_allows_only_cleanup(self):
        meter = r.Meter(self.scope); meter.deadline = 0
        with self.assertRaisesRegex(ValueError, 'WALL_DEADLINE'):
            meter.check(['info'])
        meter.check(['container', 'inspect', 'a' * 64])

    def test_pull_build_and_unapproved_cli_operations_denied(self):
        meter = r.Meter(self.scope)
        for args in (['pull', 'image'], ['build', '.'], ['run', 'image'], ['system', 'prune']):
            with self.subTest(args=args), self.assertRaisesRegex(ValueError, 'OPERATION_NOT_ALLOWED'):
                meter.check(args)
        with self.assertRaisesRegex(ValueError, 'IMPLICIT_PULL_FORBIDDEN'):
            meter.check(['create', 'image'])

    def test_cli_directory_must_be_in_metered_run_not_any_D134_child(self):
        factory = r.Meter(self.scope).cli_class()
        with self.assertRaisesRegex(ValueError, 'CLI_METERED_RUN_BOUNDARY'):
            factory(self.root, self.home / 'unmetered', self.install['docker_sha256'])
        self.assertFalse((self.home / 'unmetered').exists())

    def test_cli_counts_real_intent_created_by_underlying_command(self):
        directory = self.home / 'run-meter/health'; directory.mkdir(parents=True)
        cli = r.Meter(self.scope).cli_class()(self.root, directory, self.install['docker_sha256'])
        def simulated(instance, args, **kwargs):
            self.command(directory, instance.index, args, b'engineering')
            return {'engineering_only': True}
        with patch.object(r.DockerCommands, 'command', simulated):
            cli.command(['info'])
        self.assertEqual(r.docker_count(), 1)

    def test_resource_exact_boundary_and_no_rounding(self):
        with patch.object(r.psutil, 'virtual_memory', return_value=SimpleNamespace(available=4294967296)), \
             patch.object(r.shutil, 'disk_usage', return_value=SimpleNamespace(free=2147483648)):
            self.assertEqual(r.gate(self.scope)['state'], 'ready')
        with patch.object(r.psutil, 'virtual_memory', return_value=SimpleNamespace(available=4294967295)), \
             patch.object(r.shutil, 'disk_usage', return_value=SimpleNamespace(free=2147483648)):
            self.assertEqual(r.gate(self.scope)['state'], 'blocked_resource')

    def test_C_and_D_resource_failures_are_separate(self):
        with patch.object(r.psutil, 'virtual_memory', return_value=SimpleNamespace(available=5 * 1024**3)), \
             patch.object(r.shutil, 'disk_usage', side_effect=[SimpleNamespace(free=2147483647), SimpleNamespace(free=2147483648)]):
            self.assertEqual(r.gate(self.scope)['state'], 'blocked_disk_C')
        with patch.object(r.psutil, 'virtual_memory', return_value=SimpleNamespace(available=5 * 1024**3)), \
             patch.object(r.shutil, 'disk_usage', side_effect=[SimpleNamespace(free=2147483648), SimpleNamespace(free=2147483647)]):
            self.assertEqual(r.gate(self.scope)['state'], 'blocked_disk_D')

    def test_initial_resource_block_has_zero_dispatch_and_zero_projects(self):
        execute = self.mock_run_dependencies(ready=False)
        result = r.run(self.home / 'run-blocked', self.scope)
        self.assertEqual(result['status'], 'blocked_disk_C'); self.assertFalse(result['passed'])
        self.assertEqual(result['projects'], []); self.assertEqual(result['Docker_commands_D134_cumulative'], 0)
        execute.assert_not_called()

    def test_frozen_scope_change_denied_before_docker(self):
        execute = self.mock_run_dependencies()
        self.scope_path.write_bytes(b'{}')
        result = r.run(self.home / 'run-changed-scope', self.scope)
        self.assertFalse(result['passed']); self.assertEqual(result['projects'], [])
        execute.assert_not_called()

    def test_run_mocks_protocol_only_and_never_claims_platform_admission(self):
        execute = self.mock_run_dependencies()
        result = r.run(self.home / 'run-engineering', self.scope)
        self.assertTrue(result['passed'], result)
        self.assertEqual(execute.call_count, 2)
        self.assertEqual(len(result['projects']), 2)
        self.assertFalse(result['platform_registered']); self.assertFalse(result['production_admission'])
        self.assertFalse(result['accuracy_evaluated']); self.assertEqual(result['model_calls'], 0)

    def test_exact_completed_project_reused_without_new_task(self):
        request, _, _ = self.completed()
        before = (self.directory / 'execution-result.json').read_bytes()
        prior = r.prior_project(self.projects[0], self.scope, self.install)
        self.assertTrue(prior['reused']); self.assertEqual(prior['task_id'], request['id'])
        self.assertEqual(prior['directory'], str(self.directory.resolve()))
        self.assertEqual((self.directory / 'execution-result.json').read_bytes(), before)

    def test_resume_reuses_first_only_dispatches_second_once(self):
        request, _, _ = self.completed()
        execute = self.mock_run_dependencies()
        result = r.run(self.home / 'run-resume', self.scope)
        self.assertTrue(result['passed'], result)
        self.assertEqual(execute.call_count, 1)
        self.assertEqual(result['projects'][0]['task_id'], request['id'])
        self.assertTrue(result['projects'][0]['reused'])
        self.assertFalse(result['projects'][1]['reused'])

    def test_unresolved_launched_project_holds_without_redispatch(self):
        request, _ = self.prepare()
        r.put(self.directory / 'launch-intent.json', {'scope_sha256': r.digest(self.scope),
            'task_id': request['id'], 'request_ref': r.ref(self.directory / 'request.json')})
        execute = self.mock_run_dependencies()
        result = r.run(self.home / 'run-held', self.scope)
        self.assertFalse(result['passed']); self.assertIn('PRIOR_PROJECT_LAUNCH_UNRESOLVED', result['error'])
        self.assertFalse(result['resources_released'])
        self.assertEqual(result['status'], 'resource_unknown')
        execute.assert_not_called()

    def test_changed_method_does_not_reuse_old_identity(self):
        self.completed(); self.install['model_pack_sha256'] = 'e' * 64
        self.assertIsNone(r.prior_project(self.projects[0], self.scope, self.install))

    def test_prior_result_tamper_not_silently_rerun(self):
        self.completed(); (self.directory / 'raw.json').write_bytes(b'{}')
        with self.assertRaisesRegex(ValueError, 'PRIOR_PROJECT_OUTPUT_CHANGED'):
            r.prior_project(self.projects[0], self.scope, self.install)

    def test_prepared_but_unlaunched_project_does_not_block(self):
        self.prepare()
        self.assertIsNone(r.prior_project(self.projects[0], self.scope, self.install))

    def test_failed_execution_is_not_automatically_retried(self):
        execute = self.mock_run_dependencies(); execute.side_effect = RuntimeError('engineering failure before receipt')
        first = r.run(self.home / 'run-first-failure', self.scope)
        self.assertFalse(first['passed']); self.assertFalse(first['resources_released'])
        second = r.run(self.home / 'run-second-failure', self.scope)
        self.assertFalse(second['passed']); self.assertFalse(second['resources_released'])
        self.assertEqual(execute.call_count, 1)

    def test_invalid_output_path_rejected_before_creation(self):
        with self.assertRaisesRegex(ValueError, 'OUTPUT_BOUNDARY'):
            r.run(self.root / 'outside', self.scope)


if __name__ == '__main__':
    unittest.main()
