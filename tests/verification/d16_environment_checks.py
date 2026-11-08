# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline D16 configuration contracts; never starts services or project code.

FakeStore represents only the engineering persistence boundary. Frozen-material
and image lookups are mocked explicitly; these checks do not prove a live
database, image, project execution, or runtime isolation is ready.
"""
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
from product_console.store import StoreError
from verification.d15_local_project_checks import FakeStore, payload


def files_in(folder):
    return {path.relative_to(folder).as_posix(): sha256(path.read_bytes()).hexdigest()
            for path in folder.rglob('*') if path.is_file()}


class EnvironmentChecks(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='d16-environment-checks-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = FakeStore()
        self.imports = lp.LocalProjectRepository(self.root, self.store)
        self.record = self.imports.create(payload(), 'offline-import-1')
        self.item_id = self.record['id']
        self.repository = pe.EnvironmentRepository(self.root, self.store)
        self.originals = files_in(self.imports.base)
        self.frozen = patch.object(pe, 'frozen_inputs', return_value=None).start()
        self.image = patch.object(pe, 'probe_image', return_value=None).start()
        self.addCleanup(patch.stopall)

    def declaration(self, **changes):
        value = {'expected_source_sha256': self.record['source_sha256'],
                 'expected_project_version': 1, 'expected_revision': 0,
                 'profile_id': pe.PROFILE_ID, 'test_path': 'tests', 'timeout_seconds': 60}
        value.update(changes)
        return value

    def configure(self, **changes):
        return self.repository.configure(self.item_id, self.declaration(**changes), 'offline-environment-1')

    def reject(self, code, action):
        before = files_in(self.root)
        with self.assertRaises(StoreError) as failure:
            action()
        self.assertEqual(code, failure.exception.code)
        self.assertEqual(before, files_in(self.root), 'rejection must not create or change files')

    def assert_originals_preserved(self):
        self.assertEqual(self.originals, files_in(self.imports.base))

    def rewrite_temporary_record(self, path, value, *, repair_sidecar=True):
        """Only mutate a disposable test copy, never any historical evidence."""
        raw = lp.encoded(value)
        path.write_bytes(raw)
        if repair_sidecar:
            Path(str(path) + '.sha256').write_text(
                lp.digest(raw) + '  ' + path.name + '\n', encoding='ascii')

    def test_save_read_and_repository_restart_preserve_source(self):
        before = self.repository.get(self.item_id)
        self.assertEqual(0, before['configuration_revision'])
        self.assertEqual('not_configured', before['environment_status'])
        self.assertFalse(before['execution_ready'])
        config = self.configure()
        restored = pe.EnvironmentRepository(self.root, self.store).get(self.item_id)
        self.assertEqual(config, restored['config'])
        self.assertEqual('configured', restored['environment_status'])
        self.assertTrue(restored['binding_current'])
        self.assertFalse(restored['execution_ready'])
        self.assertEqual(pe.IMAGE, config['image_id'])
        self.assertEqual({'cpu': 1, 'memory_mib': 512, 'pids': 64,
                          'network': 'none', 'read_only': True}, config['limits'])
        self.assertNotIn(str(self.root), json.dumps(restored))
        self.assertNotIn('key_sha256', config)
        self.frozen.assert_not_called()
        self.image.assert_not_called()
        self.assert_originals_preserved()

    def test_same_key_replays_exact_config_and_conflicting_body_is_rejected(self):
        first = self.configure()
        self.assertEqual(first, self.configure())
        self.assertEqual(1, len(list(self.repository._folder(self.item_id).glob('revision-*.json'))))
        self.reject('IDEMPOTENCY_CONFLICT', lambda: self.configure(timeout_seconds=61))
        self.assert_originals_preserved()

    def test_version_source_and_project_conflicts_reject_without_lookup(self):
        for changes in ({'expected_revision': 1}, {'expected_project_version': 2},
                        {'expected_source_sha256': '0' * 64}):
            with self.subTest(changes=changes):
                self.reject('ENVIRONMENT_VERSION_CONFLICT', lambda: self.configure(**changes))
        self.configure()
        self.reject('ENVIRONMENT_VERSION_CONFLICT', lambda: self.repository.configure(
            self.item_id, self.declaration(), 'offline-environment-2'))
        self.frozen.assert_not_called()
        self.image.assert_not_called()

    def test_unknown_fields_and_boolean_or_noninteger_values_are_refused(self):
        for field in ('command', 'environment_variables', 'host_path'):
            value = self.declaration()
            value[field] = 'unsupported'
            self.reject('ENVIRONMENT_FIELDS', lambda: self.repository.configure(
                self.item_id, value, 'offline-environment-1'))
        for field in ('expected_revision', 'expected_project_version', 'timeout_seconds'):
            for invalid in (True, 12.5, '60', None):
                with self.subTest(field=field, invalid=invalid):
                    self.reject('ENVIRONMENT_FIELD_TYPE', lambda: self.configure(**{field: invalid}))
        for invalid in (9, 301):
            self.reject('ENVIRONMENT_FIELD_TYPE' if invalid < 10 else 'ENVIRONMENT_LIMIT',
                        lambda: self.configure(timeout_seconds=invalid))
        self.frozen.assert_not_called()
        self.image.assert_not_called()

    def test_test_directory_must_be_relative_and_exist_in_the_import(self):
        for path in ('../tests', '/tests', 'C:/tests', 'tests\\other', ''):
            with self.subTest(path=path):
                self.reject('LOCAL_PROJECT_PATH', lambda: self.configure(test_path=path))
        for path in ('missing', 'tests/test_example.py', 'node_modules'):
            with self.subTest(path=path):
                self.reject('ENVIRONMENT_TEST_PATH', lambda: self.configure(test_path=path))
        self.assert_originals_preserved()

    def test_unknown_profile_and_unregistered_import_are_refused(self):
        self.reject('ENVIRONMENT_PROFILE', lambda: self.configure(profile_id='unregistered-profile'))
        self.reject('ENVIRONMENT_PROJECT_NOT_FOUND', lambda: self.repository.configure(
            'local-' + '0' * 32, self.declaration(), 'offline-environment-1'))
        self.reject('IDEMPOTENCY_REQUIRED', lambda: self.repository.configure(
            self.item_id, self.declaration(), 'bad'))

    def test_other_test_method_is_kept_unconfigured(self):
        other = self.imports.create(payload({'package.json': b'{"scripts":{"test":"data only"}}'}),
                                    'offline-import-2')
        value = self.declaration(expected_source_sha256=other['source_sha256'])
        self.reject('ENVIRONMENT_METHOD', lambda: self.repository.configure(
            other['id'], value, 'offline-environment-2'))
        self.assertFalse(self.repository._folder(other['id']).exists())
        self.frozen.assert_not_called()
        self.image.assert_not_called()

    def test_source_change_prevents_configuration_and_condition_checks(self):
        self.configure()
        source = self.imports.base / self.item_id / 'source/tests/test_example.py'
        source.write_bytes(b'changed source bytes')
        self.reject('LOCAL_PROJECT_SOURCE_CHANGED', lambda: self.repository.get(self.item_id))
        self.reject('LOCAL_PROJECT_SOURCE_CHANGED', lambda: self.repository.check(
            self.item_id, {'expected_revision': 1}, 'offline-check-1'))
        self.reject('LOCAL_PROJECT_SOURCE_CHANGED', lambda: self.repository.configure(
            self.item_id, self.declaration(expected_revision=1), 'offline-environment-2'))
        self.frozen.assert_not_called()
        self.image.assert_not_called()

    def test_available_image_does_not_claim_dependency_or_execution_readiness(self):
        self.configure()
        check = self.repository.check(self.item_id, {'expected_revision': 1}, 'offline-check-1')
        rows = {row['id']: row for row in check['checks']}
        self.assertEqual('passed', rows['source']['status'])
        self.assertEqual('passed', rows['image']['status'])
        for identifier in ('dependencies', 'isolation', 'adapter'):
            self.assertEqual('blocked', rows[identifier]['status'])
        self.assertEqual('blocked', check['status'])
        self.assertFalse(check['execution_ready'])
        self.assertFalse(check['source_execution'])
        self.assertEqual(check, self.repository.get(self.item_id)['latest_check'])
        self.frozen.assert_called_once_with(self.root)
        self.image.assert_called_once_with(self.root)
        self.assert_originals_preserved()

    def test_missing_image_keeps_explicit_gap_and_idempotent_check_does_not_query_again(self):
        self.configure()
        self.image.side_effect = ValueError('offline image unavailable')
        first = self.repository.check(self.item_id, {'expected_revision': 1}, 'offline-check-1')
        self.assertEqual('blocked', next(row for row in first['checks'] if row['id'] == 'image')['status'])
        self.assertFalse(first['execution_ready'])
        self.assertEqual(first, self.repository.check(self.item_id, {'expected_revision': 1}, 'offline-check-1'))
        self.image.assert_called_once()
        self.assertEqual(1, len(list(self.repository._folder(self.item_id).glob('check-*.json'))))
        self.assert_originals_preserved()

    def test_missing_frozen_material_does_not_query_image(self):
        self.configure()
        self.frozen.side_effect = ValueError('offline frozen material unavailable')
        check = self.repository.check(self.item_id, {'expected_revision': 1}, 'offline-check-1')
        rows = {row['id']: row['status'] for row in check['checks']}
        self.assertEqual('blocked', rows['frozen_material'])
        self.assertEqual('blocked', rows['image'])
        self.image.assert_not_called()
        self.assertFalse(check['execution_ready'])

    def test_new_config_does_not_inherit_old_condition_receipt(self):
        original = self.configure()
        old = self.repository.check(self.item_id, {'expected_revision': 1}, 'offline-check-1')
        second = self.repository.configure(self.item_id,
            self.declaration(expected_revision=1, timeout_seconds=90), 'offline-environment-2')
        current = pe.EnvironmentRepository(self.root, self.store).get(self.item_id)
        self.assertEqual(second, current['config'])
        self.assertEqual(2, current['configuration_revision'])
        self.assertIsNone(current['latest_check'])
        self.assertFalse(current['execution_ready'])
        self.reject('ENVIRONMENT_VERSION_CONFLICT', lambda: self.repository.check(
            self.item_id, {'expected_revision': 1}, 'offline-check-2'))
        self.assertEqual(1, old['configuration_revision'])
        self.assertEqual(1, original['revision'])
        self.assertEqual(1, len(list(self.repository._folder(self.item_id).glob('check-*.json'))))

    def test_changed_registration_marks_config_for_review_and_refuses_new_check(self):
        self.configure()
        self.store.rows[0]['row_version'] = 2
        current = self.repository.get(self.item_id)
        self.assertEqual('needs_review', current['environment_status'])
        self.assertFalse(current['binding_current'])
        self.assertFalse(current['execution_ready'])
        self.reject('ENVIRONMENT_VERSION_CONFLICT', lambda: self.repository.check(
            self.item_id, {'expected_revision': 1}, 'offline-check-1'))
        self.frozen.assert_not_called()
        self.image.assert_not_called()

    def test_workspace_binding_and_chain_changes_are_rejected(self):
        self.configure()
        path = self.repository._folder(self.item_id) / 'revision-000001.json'
        original = lp.read_json(path)
        for field, value in (('workspace', 'different-workspace'), ('previous_sha256', '0' * 64)):
            edited = deepcopy(original)
            edited[field] = value
            self.rewrite_temporary_record(path, edited)
            self.reject('ENVIRONMENT_RECORD_CHANGED', lambda: self.repository.get(self.item_id))
        self.assert_originals_preserved()

    def latest_configuration_copy(self):
        self.configure()
        self.repository.configure(self.item_id, self.declaration(expected_revision=1), 'offline-environment-2')
        path = self.repository._folder(self.item_id) / 'revision-000002.json'
        return path, lp.read_json(path)

    def test_last_configuration_semantics_reject_changes_even_with_matching_sidecar(self):
        path, original = self.latest_configuration_copy()
        for field, value in (('profile_id', 'unregistered-profile'), ('image_id', 'sha256:' + '0' * 64),
                             ('timeout_seconds', 301), ('timeout_seconds', True),
                             ('revision', True), ('project_version', True)):
            with self.subTest(field=field, value=value):
                edited = deepcopy(original)
                edited[field] = value
                self.rewrite_temporary_record(path, edited)
                self.reject('ENVIRONMENT_RECORD_CHANGED', lambda: self.repository.get(self.item_id))
        self.assert_originals_preserved()

    def test_latest_config_extra_field_is_rejected_after_sidecar_recalculation(self):
        path, value = self.latest_configuration_copy()
        value['extra'] = 'not part of the registered schema'
        self.rewrite_temporary_record(path, value)
        self.reject('ENVIRONMENT_RECORD_CHANGED', lambda: self.repository.get(self.item_id))

    def test_latest_config_project_and_source_bindings_are_checked_beyond_digest(self):
        path, original = self.latest_configuration_copy()
        for field, value in (('project_id', str(uuid.uuid4())), ('source_sha256', '0' * 64),
                             ('import_id', 'local-' + '0' * 32)):
            with self.subTest(field=field):
                edited = deepcopy(original)
                edited[field] = value
                self.rewrite_temporary_record(path, edited)
                self.reject('ENVIRONMENT_RECORD_CHANGED', lambda: self.repository.get(self.item_id))

    def test_latest_config_nonexistent_test_directory_is_rejected_with_matching_digest(self):
        path, value = self.latest_configuration_copy()
        value['test_path'] = 'not-imported-tests'
        self.rewrite_temporary_record(path, value)
        self.reject('ENVIRONMENT_RECORD_CHANGED', lambda: self.repository.get(self.item_id))
        self.frozen.assert_not_called()
        self.image.assert_not_called()

    def test_fixed_resource_values_and_types_are_checked_on_readback(self):
        path, original = self.latest_configuration_copy()
        for field, changed in (('network', 'external'), ('memory_mib', 1024),
                               ('cpu', True), ('read_only', 1)):
            with self.subTest(field=field, changed=changed):
                value = deepcopy(original)
                value['limits'][field] = changed
                self.rewrite_temporary_record(path, value)
                self.reject('ENVIRONMENT_RECORD_CHANGED', lambda: self.repository.get(self.item_id))

    def test_receipt_cannot_change_known_gaps_into_passed_with_matching_sidecar(self):
        self.configure()
        check = self.repository.check(self.item_id, {'expected_revision': 1}, 'offline-check-1')
        path = self.repository._folder(self.item_id) / (check['id'] + '.json')
        original = lp.read_json(path)
        for identifier in ('dependencies', 'isolation', 'adapter'):
            with self.subTest(identifier=identifier):
                value = deepcopy(original)
                next(item for item in value['checks'] if item['id'] == identifier)['status'] = 'passed'
                self.rewrite_temporary_record(path, value)
                self.reject('ENVIRONMENT_RECORD_CHANGED', lambda: self.repository.get(self.item_id))
        for field, changed in (('execution_ready', True), ('source_execution', True),
                               ('status', 'conditions_checked'), ('extra', 'unknown')):
            with self.subTest(field=field):
                value = deepcopy(original)
                value[field] = changed
                self.rewrite_temporary_record(path, value)
                self.reject('ENVIRONMENT_RECORD_CHANGED', lambda: self.repository.get(self.item_id))

    def test_malformed_receipt_check_row_is_refused_as_a_record_error(self):
        self.configure()
        check = self.repository.check(self.item_id, {'expected_revision': 1}, 'offline-check-1')
        path = self.repository._folder(self.item_id) / (check['id'] + '.json')
        value = lp.read_json(path)
        value['checks'][0] = 'not a check object'
        self.rewrite_temporary_record(path, value)
        self.reject('ENVIRONMENT_RECORD_CHANGED', lambda: self.repository.get(self.item_id))

    def test_sidecar_mismatch_and_missing_sidecar_are_refused(self):
        path, value = self.latest_configuration_copy()
        value['timeout_seconds'] = 90
        self.rewrite_temporary_record(path, value, repair_sidecar=False)
        self.reject('ENVIRONMENT_RECORD_CHANGED', lambda: self.repository.get(self.item_id))
        sidecar = Path(str(path) + '.sha256')
        sidecar.unlink()
        self.reject('ENVIRONMENT_RECORD_CHANGED', lambda: self.repository.get(self.item_id))

    def test_check_fields_and_stale_config_are_refused_without_external_lookup(self):
        for value in ({'expected_revision': True}, {'expected_revision': 0},
                      {'expected_revision': 101}, {'expected_revision': 1, 'extra': 'x'}):
            self.reject('ENVIRONMENT_CHECK_FIELDS', lambda: self.repository.check(
                self.item_id, value, 'offline-check-1'))
        self.reject('ENVIRONMENT_VERSION_CONFLICT', lambda: self.repository.check(
            self.item_id, {'expected_revision': 1}, 'offline-check-1'))
        self.frozen.assert_not_called()
        self.image.assert_not_called()

    def test_route_refuses_writes_while_stopping_and_limits_body(self):
        server = SimpleNamespace(root=self.root, store=self.store,
                                 execution_admission_lock=threading.RLock(), stopping=True)
        handler = SimpleNamespace(server=server, command='POST',
            headers={'Idempotency-Key': 'offline-environment-1'},
            read_body=Mock(return_value=self.declaration()), send_json=Mock())
        self.reject('STOPPING', lambda: pe.project_environment_routes(
            handler, '/api/project-environments/' + self.item_id, {}))
        handler.read_body.assert_called_once_with(maximum=65536)
        handler.send_json.assert_not_called()
        self.frozen.assert_not_called()
        self.image.assert_not_called()


def main():
    started = datetime.now(timezone.utc)
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(EnvironmentChecks)
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(suite)
    finished = datetime.now(timezone.utc)
    stamp = started.strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]
    folder = ROOT / 'runtime/d16/checks' / stamp
    folder.mkdir(parents=True, exist_ok=False)
    log = stream.getvalue().encode('utf-8')
    with (folder / 'unittest.log').open('xb') as output:
        output.write(log)
    value = {'schema': 'd16-offline-environment-checks/v1', 'passed': result.wasSuccessful(),
        'started_at': started.isoformat(), 'finished_at': finished.isoformat(),
        'machine_seconds': (finished - started).total_seconds(),
        'tests_run': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),
        'skipped': len(result.skipped), 'source_sha256': sha256(Path(__file__).read_bytes()).hexdigest(),
        'log_sha256': sha256(log).hexdigest(),
        'scope': 'Offline engineering contracts using a temporary FakeStore and explicit mocked frozen-material/image lookups.',
        'live_database_verified': False, 'live_image_verified': False,
        'target_code_executions': 0, 'dependency_installs': 0, 'network_requests': 0}
    with (folder / 'result.json').open('x', encoding='utf-8') as output:
        json.dump(value, output, ensure_ascii=False, indent=2, sort_keys=True)
        output.write('\n')
    sys.stdout.write(stream.getvalue())
    print(json.dumps({'passed': value['passed'], 'tests_run': value['tests_run'],
                      'result': str(folder / 'result.json')}, ensure_ascii=False))
    return 0 if result.wasSuccessful() else 1


if __name__ == '__main__':
    raise SystemExit(main())
