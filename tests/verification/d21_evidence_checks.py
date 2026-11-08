# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read-only D21 evidence engineering checks; fixtures never execute targets."""
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import followup_evidence as fe, imported_tests as it, local_projects as lp
from product_console.material_analysis import analyze

OLD = 'd18-94ddb5ef8b814eb4a06659bb8fb714d0'
BEFORE = 'd18-31173c77b6d044238b60c3c959cce9bb'
AFTER = 'd18-81b8961535274d5590fd54475d3f5ad9'


def originals():
    roots = [ROOT / 'runtime/d18/jobs' / name for name in (OLD, BEFORE, AFTER)]
    roots += [ROOT / relative / it.IMPORT_ID for relative in ('runtime/d15/imports', 'runtime/d16/environments', 'runtime/d17/planning')]
    return {p.relative_to(ROOT).as_posix(): sha256(p.read_bytes()).hexdigest()
            for base in roots for p in base.rglob('*') if p.is_file()}


def copy_fixture(root, name):
    source = ROOT / 'runtime/d18/jobs' / name
    dest = root / 'runtime/d18/jobs' / name
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copytree(source, dest)
    job = it.event_state(dest)[0]
    binding = job['binding']
    relatives = []
    for prefix, revision in (('runtime/d17/planning', binding['plan_revision']), ('runtime/d16/environments', binding['environment_revision'])):
        relative = Path(prefix) / binding['import_id'] / f'revision-{revision:06d}.json'
        relatives += [relative, Path(str(relative) + '.sha256')]
    baseline = sorted((ROOT / 'runtime').glob('d*/baselines/product-console-' + job['producer_version'] + '.json'))[0]
    relatives += [baseline.relative_to(ROOT), Path(str(baseline.relative_to(ROOT)) + '.sha256'),
                  Path('releases') / ('product-console-' + job['producer_version']) / 'tools/d18_imported_tests/worker.py']
    for relative in relatives:
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / relative, target)
    return job


class EvidenceChecks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.production_before = originals()
        cls.real = {}
        for name in (OLD, BEFORE, AFTER):
            folder = ROOT / 'runtime/d18/jobs' / name
            job = it.event_state(folder)[0]
            cls.real[name] = fe.read_run(ROOT, folder, job, job['workspace'])

    @classmethod
    def tearDownClass(cls):
        if cls.production_before != originals():
            raise AssertionError('Production originals changed during read-only engineering checks')

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='d21-evidence-engineering-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.assertTrue(self.root.name.startswith('d21-evidence-engineering-'))

    def fixture(self, name=AFTER):
        job = copy_fixture(self.root, name)
        return self.root / 'runtime/d18/jobs' / name, job

    def read(self, folder, job):
        return fe.read_run(self.root, folder, job, job['workspace'])

    def unavailable(self, run):
        self.assertFalse(run['evidence_ready'])
        self.assertFalse(run['report_available'])
        self.assertFalse(run['report_issue'])
        self.assertIsNone(run['summary'])
        self.assertIsNone(run['cleanup'])
        self.assertEqual([], run['cases'])
        self.assertTrue(run['diagnostics'])

    def test_real_originals_project_exact_cases_and_supplemental_binding(self):
        for name, count in ((OLD, 24), (BEFORE, 27), (AFTER, 27)):
            run = self.real[name]
            self.assertTrue(run['evidence_ready'], run['diagnostics'])
            self.assertEqual(count, len(run['cases']))
            self.assertEqual(count, run['summary']['passed'])
            self.assertEqual(fe.digest({key: value for key, value in run.items() if key != 'evidence_sha256'}), run['evidence_sha256'])
            self.assertTrue(all(len(item['sha256']) == 64 for item in run['source_refs']))
        self.assertIsNone(self.real[OLD]['supplemental_plan_id'])
        self.assertTrue(self.real[AFTER]['supplemental_plan_id'].startswith('sp-'))
        self.assertTrue(self.real[AFTER]['confirmation_id'].startswith('sc-'))
        self.assertEqual(64, len(self.real[AFTER]['supplemental_plan_sha256']))

    def test_real_report_recovery_is_not_target_repair(self):
        comparison = fe.compare_runs(self.real[BEFORE], self.real[AFTER])
        self.assertEqual('report_recovered', comparison['classification'])
        self.assertIn('不能说明目标业务缺陷已修复', comparison['explanation'])
        self.assertEqual(0, comparison['summary']['changed'])
        self.assertTrue(any(row['key'] == 'producer_version' and not row['equal'] for row in comparison['dimensions']))
        self.assertFalse(comparison['summary']['report_before'])
        self.assertTrue(comparison['summary']['report_after'])

    def test_old_24_and_new_27_are_not_comparable(self):
        comparison = fe.compare_runs(self.real[OLD], self.real[AFTER])
        self.assertEqual('not_comparable', comparison['classification'])
        self.assertEqual(3, len(comparison['cases']['added']))
        self.assertEqual(24, len(comparison['cases']['shared']))

    def test_reading_copy_does_not_modify_any_file(self):
        folder, job = self.fixture()
        before = {p.relative_to(self.root).as_posix(): sha256(p.read_bytes()).hexdigest() for p in self.root.rglob('*') if p.is_file()}
        self.assertTrue(self.read(folder, job)['evidence_ready'])
        after = {p.relative_to(self.root).as_posix(): sha256(p.read_bytes()).hexdigest() for p in self.root.rglob('*') if p.is_file()}
        self.assertEqual(before, after)

    def test_missing_junit_does_not_reuse_recorded_passes(self):
        folder, job = self.fixture()
        (folder / 'original/tests/junit.xml').unlink()
        self.unavailable(self.read(folder, job))

    def test_changed_junit_does_not_override_worker_original(self):
        folder, job = self.fixture()
        path = folder / 'original/tests/junit.xml'
        path.write_bytes(path.read_bytes().replace(b'name="', b'name="changed-', 1))
        self.unavailable(self.read(folder, job))

    def test_changed_source_is_not_treated_as_new_fixed_version(self):
        folder, job = self.fixture()
        path = folder / 'original/source/flaskr/db.py'
        path.write_bytes(path.read_bytes() + b'\n# engineering fixture change\n')
        self.unavailable(self.read(folder, job))

    def test_worker_original_must_match_frozen_producer(self):
        folder, job = self.fixture()
        path = self.root / 'releases' / ('product-console-' + job['producer_version']) / 'tools/d18_imported_tests/worker.py'
        path.write_bytes(path.read_bytes() + b'\n# changed archived worker\n')
        self.unavailable(self.read(folder, job))

    def test_changed_plan_snapshot_is_refused(self):
        folder, job = self.fixture()
        path = folder / 'original/inputs/plan.json'
        plan = json.loads(path.read_bytes())
        plan['unexpected_fixture_field'] = True
        path.write_bytes(lp.encoded(plan))
        self.unavailable(self.read(folder, job))

    def test_changed_report_zip_is_refused(self):
        folder, job = self.fixture()
        path = folder / 'customer.zip'
        path.write_bytes(path.read_bytes() + b'changed fixture archive')
        self.unavailable(self.read(folder, job))

    def test_changed_log_is_refused(self):
        folder, job = self.fixture()
        path = folder / 'original/tests/stdout.log'
        path.write_bytes(path.read_bytes() + b'changed fixture log')
        self.unavailable(self.read(folder, job))

    def test_cleanup_and_workspace_are_required(self):
        folder, job = self.fixture()
        job['cleanup']['responsibility_retained'] = True
        self.unavailable(self.read(folder, job))
        original = it.event_state(folder)[0]
        self.unavailable(fe.read_run(self.root, folder, original, 'other-workspace'))

    def test_invalid_optional_binding_is_an_evidence_gap(self):
        folder, job = self.fixture()
        job['binding']['supplemental'] = ['invalid fixture shape']
        self.unavailable(self.read(folder, job))

    def test_duplicate_case_identity_and_ambiguous_outcomes_are_refused(self):
        invalid = [b'<testsuite><testcase classname="a" name="b"/><testcase classname="a" name="b"/></testsuite>',
            b'<testsuite><testcase classname="a" name="b"><failure/><skipped/></testcase></testsuite>',
            b'<!DOCTYPE testsuite><testsuite><testcase classname="a" name="b"/></testsuite>',
            b'<testsuite><testcase name="b"/></testsuite>', b'<testsuite/>']
        for raw in invalid:
            with self.subTest(raw=raw):
                with self.assertRaises(ValueError):
                    fe._cases(raw)

    def test_compare_refuses_same_reverse_missing_and_changed_conditions(self):
        before, after = self.real[BEFORE], self.real[AFTER]
        self.assertEqual('not_comparable', fe.compare_runs(before, before)['classification'])
        self.assertEqual('not_comparable', fe.compare_runs(after, before)['classification'])
        for key, value in [('evidence_ready', False), ('project_id', 'different'), ('source_sha256', '0' * 64),
                ('environment_sha256', None), ('worker_sha256', '0' * 64), ('suite_sha256', '0' * 64),
                ('supplemental_plan_sha256', None), ('supplemental_definition_sha256', '0' * 64),
                ('producer_version', None), ('finished_at', None)]:
            with self.subTest(key=key):
                changed = deepcopy(after)
                changed[key] = value
                self.assertEqual('not_comparable', fe.compare_runs(before, changed)['classification'])

    def test_case_added_removed_or_duplicated_prevents_comparable_claim(self):
        for mutation in ('added', 'removed', 'duplicated'):
            changed = deepcopy(self.real[AFTER])
            if mutation == 'removed':
                changed['cases'].pop()
            else:
                extra = deepcopy(changed['cases'][0])
                if mutation == 'added':
                    extra['key'] = 'case-' + '0' * 32
                changed['cases'].append(extra)
            self.assertEqual('not_comparable', fe.compare_runs(self.real[BEFORE], changed)['classification'])

    def test_skipped_or_failure_changes_do_not_claim_report_recovery(self):
        for outcome in ('skipped', 'failed', 'errors'):
            changed = deepcopy(self.real[AFTER])
            changed['cases'][0]['outcome'] = outcome
            comparison = fe.compare_runs(self.real[BEFORE], changed)
            self.assertEqual('outcomes_changed', comparison['classification'])
            self.assertEqual(1, comparison['summary']['changed'])
            self.assertIn('不证明目标业务已经修复', comparison['explanation'])

    def test_material_selection_and_other_quality_passes_cannot_close_gaps(self):
        subject = {'id': 'asset-fixture', 'kind': 'asset_group', 'name': '材料工程夹具', 'row_version': 1, 'revision': 'v1'}
        materials = [{'name': '说明', 'source': '提供者声明', 'version': 'v1', 'content': '适用范围：示例服务。\n登录与权限由管理员按岗位分配，操作日志定期保存。'}]
        plan = {'id': 'mp-' + '1' * 32, 'integrity_sha256': '2' * 64, 'analysis': analyze(materials)}
        store = type('FakeStore', (), {'subjects': lambda _self: [subject]})()
        with patch.object(fe, 'MaterialReviewPlanRepository') as repository:
            repository.return_value.list.return_value = [plan]
            first = fe.build_catalog(self.root, store, subject['id'])
            for decision in ('include', 'exclude', 'defer'):
                repository.return_value.confirmations = [{'decision': decision}]
                repository.return_value.passed_quality_jobs = [self.real[AFTER]]
                later = fe.build_catalog(self.root, store, subject['id'])
                self.assertEqual(first, later)
        self.assertEqual([], first['issues'])
        self.assertEqual([], first['jobs'])
        self.assertTrue(first['gaps'])
        self.assertTrue(any('材料未覆盖' in gap['title'] for gap in first['gaps']))
        self.assertTrue(all(gap['source_refs'] for gap in first['gaps']))

    def test_material_read_failure_remains_gap(self):
        subject = {'id': 'asset-fixture', 'kind': 'asset_group', 'name': '材料工程夹具', 'row_version': 1, 'revision': 'v1'}
        store = type('FakeStore', (), {'subjects': lambda _self: [subject]})()
        with patch.object(fe, 'MaterialReviewPlanRepository') as repository:
            repository.return_value.list.side_effect = ValueError('invalid source')
            result = fe.build_catalog(self.root, store, subject['id'])
        self.assertEqual([], result['issues'])
        self.assertEqual(1, len(result['gaps']))
        self.assertIn('原件待核', result['gaps'][0]['title'])


def main():
    started = datetime.now(timezone.utc)
    name = 'product_console/followup_evidence.py'
    before = {name: sha256((ROOT / name).read_bytes()).hexdigest()}
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(EvidenceChecks))
    after = {name: sha256((ROOT / name).read_bytes()).hexdigest()}
    finished = datetime.now(timezone.utc)
    folder = ROOT / 'runtime/d21/evidence-checks' / (started.strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    log = stream.getvalue().encode('utf-8')
    (folder / 'unittest.log').write_bytes(log)
    receipt = {'schema': 'd21-offline-evidence-checks/v1', 'passed': result.wasSuccessful() and before == after,
        'started_at': started.isoformat(), 'finished_at': finished.isoformat(), 'tests_run': result.testsRun,
        'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped),
        'source_sha256': sha256(Path(__file__).read_bytes()).hexdigest(), 'product_sha256_before': before,
        'product_sha256_after': after, 'log_sha256': sha256(log).hexdigest(),
        'originals_sha256': lp.digest(lp.encoded(originals())), 'target_executions': 0, 'dependency_installs': 0,
        'external_requests': 0, 'scope': 'Read-only historical evidence; mutations affect disposable fixture copies only.'}
    (folder / 'result.json').write_text(json.dumps(receipt, ensure_ascii=False, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    sys.stdout.write(stream.getvalue())
    print(json.dumps({'passed': receipt['passed'], 'tests_run': receipt['tests_run'], 'result': str(folder / 'result.json')}, ensure_ascii=False))
    return 0 if receipt['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
