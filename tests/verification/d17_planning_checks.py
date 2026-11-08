# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline D17 profile/plan contracts using disposable imported snapshots.

No project is imported as code, collected, launched, installed or sent anywhere.
FakeStore is an engineering fixture, not evidence of live database readiness.
"""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import local_projects as lp
from product_console import project_environments as pe
from product_console import project_planning as pp
from product_console.store import StoreError
from verification.d15_local_project_checks import FakeStore, payload


def file_map(folder):
    return {path.relative_to(folder).as_posix(): sha256(path.read_bytes()).hexdigest()
            for path in folder.rglob('*') if path.is_file()}


class PlanningChecks(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='d17-planning-checks-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = FakeStore()
        self.imports = lp.LocalProjectRepository(self.root, self.store)
        self.record = self.imports.create(payload(), 'offline-import-1')
        self.item_id = self.record['id']
        self.repository = pp.PlanningRepository(self.root, self.store)
        self.originals = file_map(self.imports.base)
        self.frozen = patch.object(pe, 'frozen_inputs', side_effect=AssertionError('No image lookup during planning')).start()
        self.image = patch.object(pe, 'probe_image', side_effect=AssertionError('No image lookup during planning')).start()
        self.addCleanup(patch.stopall)

    def new_import(self, files, key='offline-import-2'):
        return self.imports.create(payload(files), key)

    def declaration(self, **changes):
        value = {'expected_source_sha256': self.record['source_sha256'],
            'expected_project_version': 1, 'expected_revision': 0,
            'expected_environment_revision': 0}
        value.update(changes)
        return value

    def generate(self, **changes):
        return self.repository.generate(self.item_id, self.declaration(**changes), 'offline-planning-1')

    def reject(self, code, action):
        before = file_map(self.root)
        with self.assertRaises(StoreError) as failure:
            action()
        self.assertEqual(code, failure.exception.code)
        self.assertEqual(before, file_map(self.root), 'Rejected requests must preserve all existing files')

    def rewrite_disposable_record(self, value, revision=1, repair=True):
        path = self.repository._folder(self.item_id) / f'revision-{revision:06d}.json'
        raw = lp.encoded(value)
        path.write_bytes(raw)
        if repair:
            Path(str(path) + '.sha256').write_text(lp.digest(raw) + '  ' + path.name + '\n', encoding='ascii')

    def saved_record(self, revision=1):
        return lp.read_json(self.repository._folder(self.item_id) / f'revision-{revision:06d}.json')

    def test_save_restart_and_sources_preserve_imports_without_execution_claims(self):
        empty = self.repository.get(self.item_id)
        self.assertEqual(0, empty['current_revision'])
        self.assertIsNone(empty['current'])
        saved = self.generate()
        current = pp.PlanningRepository(self.root, self.store).get(self.item_id)
        self.assertEqual(saved, current['current'])
        self.assertTrue(current['binding_current'])
        self.assertFalse(current['execution_ready'])
        self.assertEqual(self.originals, file_map(self.imports.base))
        self.assertNotIn(str(self.root), json.dumps(current))
        self.assertNotIn('key_sha256', saved)
        self.assertEqual('not_run', saved['analysis']['profile']['test_inventory']['collection_status'])
        self.assertIsNone(saved['analysis']['profile']['test_inventory']['actual_cases'])
        for scene in saved['analysis']['plan']['scenarios']:
            self.assertEqual('not_executed', scene['status'])
            self.assertIs(scene['execution_ready'], False)
            self.assertTrue(scene['selection_reason'])
            self.assertTrue(scene['what'])
            self.assertTrue(scene['expected'])
            self.assertTrue(scene['conditions'])
        self.frozen.assert_not_called()
        self.image.assert_not_called()

    def test_assertion_references_bind_exact_original_lines_and_bytes(self):
        raw = b'import pytest\n\n@pytest.mark.parametrize("value", [1, 2])\ndef test_values(value):\n    assert value > 0\n'
        record = self.new_import({'tests/test_values.py': raw})
        analysis = pp.analyze(self.root, record)
        inventory = analysis['profile']['test_inventory']
        self.assertEqual(1, inventory['definition_count'])
        self.assertEqual(1, inventory['parameterized_definition_count'])
        self.assertEqual(1, inventory['assertion_count'])
        self.assertIsNone(inventory['actual_cases'])
        definition = inventory['definitions'][0]
        self.assertEqual(4, definition['source']['line'])
        source = definition['assertion_sources'][0]
        self.assertEqual({'path': 'tests/test_values.py', 'sha256': sha256(raw).hexdigest(),
                          'line': 5, 'end_line': 5, 'kind': 'assertion'}, source)
        scene = next(scene for scene in analysis['plan']['scenarios'] if scene['id'].startswith('existing-'))
        self.assertEqual('existing_assertions', scene['expected_status'])
        self.assertEqual([source], scene['expected_sources'])

    def test_function_name_and_comment_do_not_supply_missing_expectation(self):
        record = self.new_import({'tests/test_should_return_200.py': b'# Correct result is 200\ndef test_should_return_200():\n    pass\n'})
        analysis = pp.analyze(self.root, record)
        inventory = analysis['profile']['test_inventory']
        self.assertEqual(1, inventory['definition_count'])
        self.assertEqual(0, inventory['assertion_count'])
        scene = next(scene for scene in analysis['plan']['scenarios'] if scene['id'].startswith('existing-'))
        self.assertEqual('needs_confirmation', scene['expected_status'])
        self.assertEqual([], scene['expected_sources'])
        self.assertNotIn('200', scene['expected'])

    def test_nested_helper_assertions_do_not_become_outer_test_expectations(self):
        source = b'def test_outer():\n    def helper():\n        assert True\n    class Helper:\n        def check(self):\n            assert True\n    pass\n'
        record = self.new_import({'tests/test_helpers.py': source})
        inventory = pp.analyze(self.root, record)['profile']['test_inventory']
        self.assertEqual(1, inventory['definition_count'])
        self.assertEqual(0, inventory['assertion_count'])
        self.assertEqual([], inventory['definitions'][0]['assertion_sources'])

    def test_assertions_inside_conditionals_remain_in_the_test_scope(self):
        record = self.new_import({'tests/test_condition.py': b'def test_value(value):\n    if value:\n        assert value > 0\n'})
        inventory = pp.analyze(self.root, record)['profile']['test_inventory']
        self.assertEqual(1, inventory['assertion_count'])
        self.assertEqual(3, inventory['definitions'][0]['assertion_sources'][0]['line'])

    def test_html_without_tests_still_has_candidate_plan_and_missing_rules(self):
        record = self.new_import({'index.html': b'<title>Everything passes</title><button>Save</button><script>/* not run */</script>'})
        analysis = pp.analyze(self.root, record)
        self.assertEqual(0, analysis['profile']['test_inventory']['definition_count'])
        self.assertTrue(analysis['profile']['unknowns'])
        scene = next(item for item in analysis['plan']['scenarios'] if item['id'] == 'page-candidate')
        self.assertEqual('needs_confirmation', scene['expected_status'])
        self.assertEqual([], scene['expected_sources'])
        self.assertNotIn('Everything passes', scene['expected'])
        self.assertTrue(scene['unknowns'])

    def test_unrecognized_input_retains_requirements_candidate(self):
        record = self.new_import({'project.txt': b'Material only.'})
        analysis = pp.analyze(self.root, record)
        self.assertTrue(any(item['id'] == 'requirements-candidate' for item in analysis['plan']['scenarios']))
        self.assertTrue(all(item['status'] == 'not_executed' for item in analysis['plan']['scenarios']))

    def test_source_statements_and_package_scripts_are_never_executed(self):
        marker = self.root / 'must-not-exist'
        source = f'from pathlib import Path\nPath({str(marker)!r}).write_text("not allowed")\nraise RuntimeError("must not run")\n'.encode('utf-8')
        record = self.new_import({'setup.py': source, 'package.json': b'{"scripts":{"test":"do-not-run"}}'})
        value = pp.analyze(self.root, record)
        self.assertFalse(marker.exists())
        self.assertIsNone(value['profile']['test_inventory']['actual_cases'])
        self.frozen.assert_not_called()
        self.image.assert_not_called()

    def test_invalid_syntax_retains_parse_gap_instead_of_zero_coverage_claim(self):
        record = self.new_import({'tests/test_broken.py': b'def test_broken(:\n'})
        profile = pp.analyze(self.root, record)['profile']
        self.assertEqual(0, profile['analysis_limits']['python_files_parsed'])
        self.assertEqual(1, profile['analysis_limits']['python_files_not_parsed'])
        self.assertTrue(profile['analysis_limits']['warnings'])
        self.assertIsNone(profile['test_inventory']['actual_cases'])

    def test_failed_parse_attempts_consume_file_budget(self):
        record = self.new_import({f'tests/test_{index}.py': b'def broken(:\n' for index in range(3)})
        with patch.dict(pp.LIMITS, {'python_files': 2}):
            limits = pp.analyze(self.root, record)['profile']['analysis_limits']
        self.assertEqual(0, limits['python_files_parsed'])
        self.assertEqual(3, limits['python_files_not_parsed'])
        self.assertTrue(any('test_2.py' in line and '预算' in line for line in limits['warnings']))

    def test_file_byte_and_node_limits_leave_explicit_gaps(self):
        record = self.new_import({'tests/test_big.py': b'#' + b'x' * 90 + b'\n',
                                  'tests/test_other.py': b'def test_other():\n    assert True\n'})
        with patch.dict(pp.LIMITS, {'file_bytes': 80}):
            profile = pp.analyze(self.root, record)['profile']
        self.assertEqual(1, profile['analysis_limits']['python_files_not_parsed'])
        self.assertTrue(profile['analysis_limits']['warnings'])
        with patch.dict(pp.LIMITS, {'ast_nodes': 2}):
            profile = pp.analyze(self.root, record)['profile']
        self.assertGreaterEqual(profile['analysis_limits']['python_files_not_parsed'], 1)
        self.assertTrue(profile['analysis_limits']['warnings'])

    def test_project_metadata_uses_explicit_file_range_instead_of_ambiguous_field_line(self):
        raw = b'[tool.example]\nname="other"\n\n[project]\nname="expected-project"\ndescription="Declared purpose"\n'
        record = self.new_import({'pyproject.toml': raw})
        fact = next(item for item in pp.analyze(self.root, record)['profile']['facts'] if item['id'] == 'project-name')
        self.assertEqual('expected-project', fact['value'])
        self.assertEqual('material_declaration', fact['classification'])
        source = fact['sources'][0]
        # TOML metadata is explicitly a file-level source. The range must
        # include the actual project declaration, not pretend a regex found
        # the right field when another section has the same name.
        self.assertEqual('project_metadata', source['kind'])
        self.assertEqual(1, source['line'])
        self.assertEqual(len(raw.splitlines()), source['end_line'])
        self.assertLessEqual(source['line'], 5)
        self.assertGreaterEqual(source['end_line'], 5)
        self.assertEqual(sha256(raw).hexdigest(), fact['sources'][0]['sha256'])

    def test_same_key_replays_and_conflict_creates_no_revision(self):
        first = self.generate()
        self.assertEqual(first, self.generate())
        self.assertEqual(1, self.repository.get(self.item_id)['current_revision'])
        self.reject('IDEMPOTENCY_CONFLICT', lambda: self.repository.generate(
            self.item_id, self.declaration(expected_revision=1), 'offline-planning-1'))

    def test_versions_source_and_environment_conflicts_preserve_files(self):
        for change in ({'expected_project_version': 2}, {'expected_source_sha256': '0' * 64},
                       {'expected_revision': 1}, {'expected_environment_revision': 1}):
            self.reject('PLANNING_VERSION_CONFLICT', lambda change=change: self.repository.generate(
                self.item_id, self.declaration(**change), 'offline-planning-1'))

    def test_unknown_fields_boolean_versions_and_invalid_keys_are_refused(self):
        self.reject('PLANNING_FIELDS', lambda: self.repository.generate(self.item_id, self.declaration(extra='x'), 'offline-planning-1'))
        for field in ('expected_project_version', 'expected_revision', 'expected_environment_revision'):
            for value in (True, '1', -1):
                self.reject('PLANNING_VERSION', lambda field=field, value=value: self.repository.generate(
                    self.item_id, self.declaration(**{field: value}), 'offline-planning-1'))
        self.reject('PLANNING_SOURCE', lambda: self.repository.generate(
            self.item_id, self.declaration(expected_source_sha256='not-a-digest'), 'offline-planning-1'))
        self.reject('IDEMPOTENCY_REQUIRED', lambda: self.repository.generate(self.item_id, self.declaration(), 'short'))

    def test_history_is_immutable_and_selected_revision_is_not_latest_alias(self):
        first = self.generate()
        old_files = file_map(self.repository.base)
        second = self.repository.generate(self.item_id, self.declaration(expected_revision=1), 'offline-planning-2')
        latest = self.repository.get(self.item_id)
        historical = self.repository.get(self.item_id, 1)
        self.assertEqual(2, latest['current_revision'])
        self.assertEqual(second, latest['current'])
        self.assertEqual(1, historical['selected_revision'])
        self.assertEqual(first, historical['current'])
        self.assertTrue(all(file_map(self.repository.base)[name] == digest for name, digest in old_files.items()))
        self.reject('PLANNING_REVISION', lambda: self.repository.get(self.item_id, 3))

    def test_environment_revision_change_keeps_old_snapshot_and_requires_new_plan(self):
        first = self.generate()
        self.repository.environments.configure(self.item_id, {
            'expected_source_sha256': self.record['source_sha256'], 'expected_project_version': 1,
            'expected_revision': 0, 'profile_id': pe.PROFILE_ID, 'test_path': 'tests', 'timeout_seconds': 60}, 'offline-environment-1')
        stale = self.repository.get(self.item_id)
        self.assertFalse(stale['binding_current'])
        self.assertEqual(0, stale['current']['environment_revision'])
        self.reject('PLANNING_VERSION_CONFLICT', lambda: self.repository.generate(
            self.item_id, self.declaration(expected_revision=1), 'offline-planning-2'))
        second = self.repository.generate(self.item_id, self.declaration(expected_revision=1, expected_environment_revision=1), 'offline-planning-2')
        current = self.repository.get(self.item_id)
        self.assertTrue(current['binding_current'])
        self.assertEqual(1, second['environment_revision'])
        self.assertEqual(first, self.repository.get(self.item_id, 1)['current'])
        self.assertFalse(self.repository.get(self.item_id, 1)['binding_current'])
        self.assertFalse(current['execution_ready'])

    def test_registration_change_marks_old_plan_for_review(self):
        self.generate()
        self.store.rows[0]['row_version'] = 2
        result = self.repository.get(self.item_id)
        self.assertFalse(result['binding_current'])
        self.assertEqual(1, result['current']['project_version'])
        self.reject('PLANNING_VERSION_CONFLICT', lambda: self.repository.generate(
            self.item_id, self.declaration(expected_revision=1), 'offline-planning-2'))

    def test_loaded_rule_digest_mismatch_refuses_generation_and_existing_record_read(self):
        with patch.object(pp, 'LOADED_RULE_SHA', '0' * 64):
            self.reject('PLANNING_RULE_CHANGED', lambda: self.generate())
        self.assertFalse(self.repository.base.exists(), 'No plan file is created when loaded rule bytes are stale')
        self.generate()
        with patch.object(pp, 'LOADED_RULE_SHA', '0' * 64):
            self.reject('PLANNING_RECORD_CHANGED', lambda: self.repository.get(self.item_id))
            self.reject('PLANNING_RECORD_CHANGED', lambda: self.repository.generate(
                self.item_id, self.declaration(expected_revision=1), 'offline-planning-2'))

    def test_source_change_blocks_read_and_generate_without_overwrite(self):
        self.generate()
        source = self.imports.base / self.item_id / 'source/tests/test_example.py'
        source.write_bytes(b'def test_example():\n    assert False\n')
        self.reject('LOCAL_PROJECT_SOURCE_CHANGED', lambda: self.repository.get(self.item_id))
        self.reject('LOCAL_PROJECT_SOURCE_CHANGED', lambda: self.repository.generate(
            self.item_id, self.declaration(expected_revision=1), 'offline-planning-2'))

    def test_semantic_changes_are_refused_even_after_sidecar_recalculation(self):
        self.generate()
        original = self.saved_record()
        variants = []
        for field, value in (('workspace', 'another-workspace'), ('project_id', 'another-project'),
                             ('source_sha256', '0' * 64), ('rule_version', 'unknown/v1')):
            changed = deepcopy(original)
            changed[field] = value
            variants.append(changed)
        changed = deepcopy(original)
        changed['analysis']['plan']['scenarios'][0]['execution_ready'] = True
        variants.append(changed)
        changed = deepcopy(original)
        changed['analysis']['profile']['test_inventory']['actual_cases'] = 1
        variants.append(changed)
        changed = deepcopy(original)
        changed['analysis']['plan']['scenarios'][0]['expected_sources'][0]['line'] = 1
        variants.append(changed)
        for changed in variants:
            with self.subTest(change=changed):
                self.rewrite_disposable_record(changed)
                self.reject('PLANNING_RECORD_CHANGED', lambda: self.repository.get(self.item_id))
        self.rewrite_disposable_record(original)

    def test_record_extra_fields_missing_sidecar_and_mismatched_digest_are_refused(self):
        self.generate()
        original = self.saved_record()
        changed = deepcopy(original)
        changed['extra'] = 'not allowed'
        self.rewrite_disposable_record(changed)
        self.reject('PLANNING_RECORD_CHANGED', lambda: self.repository.get(self.item_id))
        self.rewrite_disposable_record(original)
        changed = deepcopy(original)
        changed['created_at'] = 'changed'
        self.rewrite_disposable_record(changed, repair=False)
        self.reject('PLANNING_RECORD_CHANGED', lambda: self.repository.get(self.item_id))
        self.rewrite_disposable_record(original)
        sidecar = self.repository._folder(self.item_id) / 'revision-000001.json.sha256'
        sidecar.unlink()
        self.reject('PLANNING_RECORD_CHANGED', lambda: self.repository.get(self.item_id))

    def test_environment_snapshot_cannot_claim_readiness_or_unknown_version(self):
        self.generate()
        original = self.saved_record()
        for change in ({'execution_ready': True}, {'configuration_revision': 1}, {'configuration_sha256': '0' * 64}):
            changed = deepcopy(original)
            changed['environment_snapshot'].update(change)
            self.rewrite_disposable_record(changed)
            self.reject('PLANNING_RECORD_CHANGED', lambda: self.repository.get(self.item_id))
        self.rewrite_disposable_record(original)

    def test_revision_limit_refuses_new_write_but_preserves_history(self):
        with patch.dict(pp.LIMITS, {'revisions': 1}):
            self.generate()
            self.reject('PLANNING_HISTORY_LIMIT', lambda: self.repository.generate(
                self.item_id, self.declaration(expected_revision=1), 'offline-planning-2'))

    def test_route_limits_queries_and_refuses_write_while_stopping(self):
        server = SimpleNamespace(root=self.root, store=self.store,
            execution_admission_lock=threading.RLock(), stopping=True)
        handler = SimpleNamespace(server=server, command='POST', headers={'Idempotency-Key': 'offline-planning-1'},
            read_body=Mock(return_value=self.declaration()), send_json=Mock())
        path = '/api/project-planning/' + self.item_id
        self.reject('STOPPING', lambda: pp.project_planning_routes(handler, path, {}))
        handler.read_body.assert_called_once_with(maximum=65536)
        handler.send_json.assert_not_called()
        self.reject('PLANNING_QUERY', lambda: pp.project_planning_routes(handler, path, {'revision': ['1']}))
        handler.command = 'GET'
        for query in ({'extra': ['x']}, {'revision': ['1', '2']}, {'revision': ['not-a-number']}):
            self.reject('PLANNING_QUERY', lambda query=query: pp.project_planning_routes(handler, path, query))


def main():
    started = datetime.now(timezone.utc)
    product_before = sha256((working_path(ROOT, 'product_console/project_planning.py')).read_bytes()).hexdigest()
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(PlanningChecks)
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    product_after = sha256((working_path(ROOT, 'product_console/project_planning.py')).read_bytes()).hexdigest()
    finished = datetime.now(timezone.utc)
    folder = ROOT / 'runtime/d17/checks' / (started.strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    log = stream.getvalue().encode('utf-8')
    with (folder / 'unittest.log').open('xb') as output:
        output.write(log)
    value = {'schema': 'd17-offline-planning-checks/v1',
        'passed': result.wasSuccessful() and product_before == product_after,
        'started_at': started.isoformat(), 'finished_at': finished.isoformat(),
        'machine_seconds': (finished - started).total_seconds(), 'tests_run': result.testsRun,
        'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped),
        'source_sha256': sha256(Path(__file__).read_bytes()).hexdigest(),
        'product_sha256_before': product_before, 'product_sha256_after': product_after,
        'log_sha256': sha256(log).hexdigest(), 'live_database_verified': False, 'live_image_verified': False,
        'target_code_executions': 0, 'dependency_installs': 0, 'network_requests': 0,
        'scope': 'Offline engineering contracts using disposable imported snapshots and FakeStore; no project imports or test collection.'}
    with (folder / 'result.json').open('x', encoding='utf-8') as output:
        json.dump(value, output, ensure_ascii=False, indent=2, sort_keys=True)
        output.write('\n')
    sys.stdout.write(stream.getvalue())
    print(json.dumps({'passed': value['passed'], 'tests_run': value['tests_run'], 'result': str(folder / 'result.json')}, ensure_ascii=False))
    return 0 if value['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
