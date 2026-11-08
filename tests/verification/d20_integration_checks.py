# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D20 integration checks with offline temporary engineering fixtures.

No project, service, container or network action is run. Existing source
records are copied to a disposable directory and read only for binding.
"""
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import io
from io import BytesIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import imported_tests as it
from product_console import local_projects as lp
from product_console import supplemental_planning as sp
from product_console import supplemental_suite as suite
from product_console.store import StoreError
from tools.delivery_guard import scan_archive_bytes
from verification.d20_planning_checks import SupplementalPlanningChecks
from verification.d20_runtime_checks import junit


class IntegrationChecks(unittest.TestCase):
    def setUp(self):
        self.fixture = SupplementalPlanningChecks('runTest')
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.root, self.store, self.repo = self.fixture.root, self.fixture.store, self.fixture.repo
        self.plan = self.fixture.create()
        self.confirmation = self.fixture.confirm(self.plan)
        self.binding = deepcopy(self.plan['binding'])
        self.binding.update(test_path='tests', timeout_seconds=180, image_id=it.IMAGE,
                            worker_sha256=sha256((ROOT / 'tools/d18_imported_tests/worker.py').read_bytes()).hexdigest())
        self.manager = it.ImportedTestManager(self.root, self.store)
        self.input_patch = patch.object(self.manager, 'inputs', side_effect=lambda _: (
            deepcopy(self.fixture.record), deepcopy(self.store.rows[0]), {'revision': 2}, deepcopy(self.binding)))
        self.input_patch.start()
        self.addCleanup(self.input_patch.stop)
        self.old_patch = patch.object(it, 'old_responsibility', return_value=False)
        self.old_patch.start()
        self.addCleanup(self.old_patch.stop)

    def request(self):
        return {'import_id': it.IMPORT_ID, 'expected_project_version': 1,
                'expected_source_sha256': it.SOURCE_SHA, 'expected_plan_revision': 2,
                'expected_environment_revision': 2,
                'supplemental_plan_id': self.plan['id'], 'expected_supplemental_sha256': self.plan['sha256'],
                'confirmation_id': self.confirmation['id']}

    def reject_without_job(self, payload):
        with patch.object(it.threading, 'Thread') as thread:
            with self.assertRaises(StoreError):
                self.manager.admit(payload, 'd20-engineering-job-1')
            thread.assert_not_called()
        self.assertFalse(self.manager.base.exists())
        self.assertEqual({}, self.manager.jobs)

    def test_missing_and_wrong_confirmation_create_no_job_or_thread(self):
        missing = self.request()
        del missing['confirmation_id']
        self.reject_without_job(missing)
        wrong = self.request()
        wrong['confirmation_id'] = 'sc-' + 'f' * 32
        self.reject_without_job(wrong)

    def test_changed_current_project_binding_rejects_before_job_creation(self):
        self.store.rows[0]['row_version'] = 2
        self.reject_without_job(self.request())

    def test_unavailable_prepared_environment_returns_blocked_without_starting_task(self):
        # Exercise the actual input chain, not a mock of ImportedTestManager.inputs.
        self.input_patch.stop()
        with patch.object(it, 'require_execution', return_value=None) as baseline, \
             patch.object(it, 'probe_image', side_effect=ValueError('engineering environment unavailable')) as probe, \
             patch.object(it.threading, 'Thread') as thread:
            with self.assertRaises(StoreError) as failure:
                self.manager.admit(self.request(), 'd20-engineering-environment-offline')
            self.assertEqual('IMPORTED_TEST_ENVIRONMENT_UNAVAILABLE', failure.exception.code)
            self.assertEqual(409, failure.exception.status)
            baseline.assert_called()
            probe.assert_called()
            thread.assert_not_called()
            self.assertFalse(self.manager.base.exists())
            self.assertEqual({}, self.manager.jobs)
            catalog = self.manager.catalog()
            row = next(item for item in catalog['items'] if item['import_id'] == it.IMPORT_ID)
            self.assertIs(row['ready'], False)
            self.assertTrue(row['blocked_reason'])
            self.assertEqual(self.plan, self.repo.detail(self.plan['id'])['plan'])
            self.assertEqual(self.confirmation, self.repo.detail(self.plan['id'])['confirmations'][0])

    def test_confirmed_task_sends_exact_plan_and_confirmation_to_worker_thread(self):
        with patch.object(it.threading, 'Thread') as thread:
            job, created = self.manager.admit(self.request(), 'd20-engineering-job-2')
            self.assertTrue(created)
            thread.return_value.start.assert_called_once_with()
            args = thread.call_args.kwargs['args']
            self.assertEqual(4, len(args))
            self.assertEqual(job['id'], args[0])
            self.assertEqual(self.plan, args[3][0])
            self.assertEqual(self.confirmation, args[3][1])
            internal = self.manager.jobs[job['id']]
            self.assertEqual(self.plan['id'], internal['binding']['supplemental']['plan_id'])
            self.assertEqual(self.confirmation['sha256'], internal['binding']['supplemental']['confirmation_sha256'])
            self.assertEqual(22, len(args[1]))
            self.assertEqual(suite.SUITE_SHA256, internal['binding']['supplemental']['suite_sha256'])

    def test_legacy_public_shape_has_no_supplemental_fields(self):
        request = {key: value for key, value in self.request().items() if key not in it.SUPPLEMENTAL_FIELDS}
        with patch.object(it.threading, 'Thread') as thread:
            job, created = self.manager.admit(request, 'd20-engineering-legacy-1')
            self.assertTrue(created)
            self.assertEqual(set(it.PUBLIC), set(job))
            self.assertNotIn('supplemental', self.manager.jobs[job['id']]['binding'])
            self.assertEqual(3, len(thread.call_args.kwargs['args']))

    def prepared_payload(self):
        _, _, supplement_binding = self.repo.admitted(self.plan['id'], self.plan['sha256'],
                                                       self.confirmation['id'], self.binding)
        binding = deepcopy(self.binding)
        binding['supplemental'] = supplement_binding
        job = {'binding': binding}
        folder = self.root / ('engineering-payload-' + uuid.uuid4().hex)
        lp.save_new(folder / 'original/inputs/supplemental-plan.json', self.plan)
        lp.save_new(folder / 'original/inputs/supplemental-confirmation.json', self.confirmation)
        lp.save_new(folder / 'original/supplemental' / suite.SUITE_PATH, suite.SUITE_BYTES)
        lp.save_new(folder / 'original/tests/junit.xml', junit())
        result = {'status': 'completed', 'supplemental_summary':
                  {'passed': 3, 'failed': 0, 'errors': 0, 'skipped': 0, 'total': 3}}
        return folder, job, result

    def test_supplemental_payload_references_exact_plan_confirmation_and_suite(self):
        folder, job, result = self.prepared_payload()
        payload = it.supplemental_payload(folder, job, result)
        self.assertEqual(suite.SUITE_BYTES, payload['generated/' + suite.SUITE_PATH])
        self.assertEqual(self.plan, json.loads(payload['supplemental-plan.json']))
        self.assertEqual(self.confirmation, json.loads(payload['supplemental-confirmation.json']))

    def test_original_plan_confirmation_whitespace_and_duplicate_key_are_refused(self):
        for name in ('supplemental-plan.json', 'supplemental-confirmation.json'):
            for kind in ('whitespace', 'duplicate'):
                with self.subTest(name=name, kind=kind):
                    folder, job, result = self.prepared_payload()
                    path = folder / 'original/inputs' / name
                    original = path.read_bytes()
                    if kind == 'whitespace':
                        altered = original + b' '
                    else:
                        item = json.loads(original)
                        duplicate = (',"id":' + json.dumps(item['id']) + '}\n').encode('utf-8')
                        altered = original.rstrip()[:-1] + duplicate
                    path.write_bytes(altered)
                    with self.assertRaises(ValueError):
                        it.supplemental_payload(folder, job, result)

    def test_wrong_bound_identifiers_or_suite_content_are_refused(self):
        for field in ('plan_id', 'plan_sha256', 'confirmation_id', 'confirmation_sha256', 'suite_sha256'):
            with self.subTest(field=field):
                folder, job, result = self.prepared_payload()
                job['binding']['supplemental'][field] = 'incorrect'
                with self.assertRaises(ValueError):
                    it.supplemental_payload(folder, job, result)
        folder, job, result = self.prepared_payload()
        (folder / 'original/supplemental' / suite.SUITE_PATH).write_bytes(b'changed')
        with self.assertRaises(ValueError):
            it.supplemental_payload(folder, job, result)

    def test_missing_or_wrong_new_junit_cannot_produce_payload(self):
        folder, job, result = self.prepared_payload()
        (folder / 'original/tests/junit.xml').unlink()
        with self.assertRaises((ValueError, OSError)):
            it.supplemental_payload(folder, job, result)
        folder, job, result = self.prepared_payload()
        (folder / 'original/tests/junit.xml').write_bytes(junit(list(suite.CASE_IDS)[:2]))
        with self.assertRaises(ValueError):
            it.supplemental_payload(folder, job, result)

    def prepare_publish(self, *, supplemental=True, embedded_host_path=False):
        folder = self.root / ('engineering-publication-' + uuid.uuid4().hex)
        folder.mkdir()
        plan = deepcopy(self.plan)
        confirmation = deepcopy(self.confirmation)
        if embedded_host_path:
            # Engineering negative only: keep this in a JSON-only quote, so the
            # actual ZIP JSON gate must detect it after all seals are repaired.
            plan['cases'][0]['source_refs'][0]['quote'] = 'C:/Users/example/engineering-only.txt'
            plan = sp.seal({k: v for k, v in plan.items() if k != 'sha256'})
            confirmation['plan_sha256'] = plan['sha256']
            confirmation = sp.seal({k: v for k, v in confirmation.items() if k != 'sha256'})
        binding = deepcopy(self.binding)
        if supplemental:
            _, _, supplement_binding = self.repo.admitted(self.plan['id'], self.plan['sha256'],
                                                           self.confirmation['id'], self.binding)
            supplement_binding['plan_sha256'] = plan['sha256']
            supplement_binding['confirmation_sha256'] = confirmation['sha256']
            binding['supplemental'] = supplement_binding
            lp.save_new(folder / 'original/inputs/supplemental-plan.json', plan)
            lp.save_new(folder / 'original/inputs/supplemental-confirmation.json', confirmation)
            lp.save_new(folder / 'original/supplemental' / suite.SUITE_PATH, suite.SUITE_BYTES)
        source_entries = deepcopy(self.fixture.record['files'])
        lp.save_new(folder / 'original/inputs/source-files.json', source_entries)
        lp.save_new(folder / 'original/inputs/plan.json', {'revision': 2})
        for entry in source_entries:
            lp.save_new(folder / 'original/source' / entry['path'],
                        (self.fixture.import_folder / 'source' / entry['path']).read_bytes())
        for name in ('stdout.log', 'stderr.log', 'collection-stdout.log', 'collection-stderr.log'):
            lp.save_new(folder / 'original/tests' / name, b'engineering fixture\n')
        lp.save_new(folder / 'original/tests/junit.xml', junit() if supplemental else junit(names=[]))
        cleanup = {'cleanup_state': 'cleaned', 'exit_confirmed': True, 'removed': True,
                   'actual_pid_after_exit': 0, 'responsibility_retained': False}
        lp.save_new(folder / 'original/tests/container-receipt.json', {**cleanup, 'artifact_unavailable': []})
        total = 27 if supplemental else 24
        result = {'status': 'completed', 'summary': {'passed': total, 'failed': 0, 'errors': 0, 'skipped': 0, 'total': total},
                  'cleanup': cleanup}
        if supplemental:
            result['supplemental_summary'] = {'passed': 3, 'failed': 0, 'errors': 0, 'skipped': 0, 'total': 3}
        job = {'id': 'd18-' + uuid.uuid4().hex, 'import_id': it.IMPORT_ID,
               'project_id': self.fixture.record['project_id'], 'project_name': self.fixture.record['name'],
               'source_sha256': it.SOURCE_SHA, 'plan_revision': 2, 'environment_revision': 2, 'binding': binding}
        return folder, job, result, plan, confirmation

    def test_complete_publish_preserves_actual_multiline_source_and_passes_zip_json_gate(self):
        folder, job, result, plan, confirmation = self.prepare_publish()
        self.assertTrue(any('\n' in ref['quote'] and 'if ' in ref['quote']
                            for case in plan['cases'] for ref in case['source_refs']))
        sealed = it.publish(folder, job, result)
        raw = (folder / 'customer.zip').read_bytes()
        self.assertEqual(sealed['archive_sha256'], sha256(raw).hexdigest())
        self.assertIs(scan_archive_bytes(raw)['portability_passed'], True)
        with zipfile.ZipFile(BytesIO(raw)) as archive:
            self.assertEqual(plan, json.loads(archive.read('supplemental-plan.json')))
            self.assertEqual(confirmation, json.loads(archive.read('supplemental-confirmation.json')))
            self.assertEqual(suite.SUITE_BYTES, archive.read('generated/' + suite.SUITE_PATH))
            self.assertEqual(22, len([name for name in archive.namelist() if name.startswith('original/source/')]))
            summary = json.loads(archive.read('quality-summary.json'))
            self.assertEqual(24, summary['original_summary']['total'])
            self.assertEqual(3, summary['supplemental_summary']['total'])
            self.assertEqual(27, summary['summary']['total'])

    def test_json_only_host_path_is_denied_after_resealing_all_bindings(self):
        folder, job, result, plan, confirmation = self.prepare_publish(embedded_host_path=True)
        self.assertTrue(sp.valid_seal(plan))
        self.assertTrue(sp.valid_seal(confirmation))
        self.assertEqual(plan['sha256'], job['binding']['supplemental']['plan_sha256'])
        self.assertEqual(confirmation['sha256'], job['binding']['supplemental']['confirmation_sha256'])
        # Prove this passes the original/binding validator and reaches the ZIP gate.
        self.assertTrue(it.supplemental_payload(folder, job, result))
        with self.assertRaisesRegex(ValueError, 'CUSTOMER_PACKAGE_PATH_GATE'):
            it.publish(folder, job, result)
        self.assertFalse((folder / 'customer.zip').exists())

    def test_existing_original_only_24_case_publication_remains_valid(self):
        folder, job, result, _, _ = self.prepare_publish(supplemental=False)
        it.publish(folder, job, result)
        raw = (folder / 'customer.zip').read_bytes()
        self.assertIs(scan_archive_bytes(raw)['portability_passed'], True)
        with zipfile.ZipFile(BytesIO(raw)) as archive:
            self.assertEqual(22, len([name for name in archive.namelist() if name.startswith('original/source/')]))
            self.assertNotIn('supplemental-plan.json', archive.namelist())
            self.assertNotIn('generated/' + suite.SUITE_PATH, archive.namelist())
            summary = json.loads(archive.read('quality-summary.json'))
            self.assertEqual(24, summary['summary']['total'])
            self.assertNotIn('supplemental_summary', summary)


def main():
    started = datetime.now(timezone.utc)
    names = ['product_console/imported_tests.py', 'product_console/imported_test_runtime.py',
             'product_console/supplemental_planning.py', 'product_console/supplemental_suite.py',
             'tools/d18_imported_tests/worker.py']
    before = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in names}
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(IntegrationChecks))
    after = {name: sha256((ROOT / name).read_bytes()).hexdigest() for name in names}
    finished = datetime.now(timezone.utc)
    folder = ROOT / 'runtime/d20/integration-checks' / (started.strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    log = stream.getvalue().encode('utf-8')
    (folder / 'unittest.log').write_bytes(log)
    receipt = {'schema': 'd20-offline-integration-checks/v1', 'passed': result.wasSuccessful() and before == after,
        'started_at': started.isoformat(), 'finished_at': finished.isoformat(),
        'machine_seconds': (finished - started).total_seconds(), 'tests_run': result.testsRun,
        'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped),
        'source_sha256': sha256(Path(__file__).read_bytes()).hexdigest(), 'product_sha256_before': before,
        'product_sha256_after': after, 'log_sha256': sha256(log).hexdigest(),
        'target_executions': 0, 'dependency_installs': 0, 'external_requests': 0,
        'scope': 'Disposable copied project records, fixture JUnit, fake store and simulated thread; no target action.'}
    with (folder / 'result.json').open('x', encoding='utf-8') as output:
        json.dump(receipt, output, ensure_ascii=False, indent=2, sort_keys=True)
        output.write('\n')
    sys.stdout.write(stream.getvalue())
    print(json.dumps({'passed': receipt['passed'], 'tests_run': receipt['tests_run'], 'result': str(folder / 'result.json')}, ensure_ascii=False))
    return 0 if receipt['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
