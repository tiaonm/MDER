# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D21 follow-up repository contracts using disposable engineering fixtures.

No service, container, project test, network action, or live database write is
performed. Saved project records are only copied and read as evidence.
"""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import io
import json
from pathlib import Path
import re
import shutil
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
from product_console import followup_evidence as evidence
from product_console import imported_tests as imported
from product_console import followups as fu
from product_console.store import StoreError, canonical
from verification.d19_analysis_checks import PlanFixtureStore
from verification.d21_evidence_checks import copy_fixture


class FixtureStore(PlanFixtureStore):
    """Models transaction serialization, not actual database isolation."""
    def __init__(self, workspace='d21-engineering-workspace'):
        super().__init__(workspace)
        self.actor = 'D21 engineering fixture'

    def command(self, key, action, payload, operation):
        if (not isinstance(key, str) or not 8 <= len(key) <= 128
                or not all(c.isalnum() or c in '-_.:' for c in key)):
            raise StoreError('IDEMPOTENCY_REQUIRED', '工程写入需要有效请求标识。')
        return super().command(key, action, payload, operation)

    def execute(self, statement, values):
        if statement.startswith('SELECT row_version FROM subjects WHERE workspace='):
            return self
        if not statement.startswith('SELECT response FROM commands WHERE workspace='):
            raise AssertionError('Unexpected fixture query: ' + statement)
        selected = [deepcopy(response) for (ws, _), (_, response) in self.commands.items()
                    if ws == values[0]]
        parameters = iter(values[1:])
        pattern = r"response->'subject'->>'id'=%s|response->>'(\w+)'(?:=%s| IN \(([^)]+)\))"
        where = statement.split(' ORDER BY ', 1)[0]
        for match in re.finditer(pattern, where):
            field = match.group(1)
            choices = [next(parameters) for _ in range(match.group(2).count('%s'))] if match.group(2) else [next(parameters)]
            selected = [row for row in selected if
                        (row.get(field) if field else row.get('subject', {}).get('id')) in choices]
        self.assert_consumed(parameters)
        self.selected = [{'response': row} for row in sorted(selected,
                         key=lambda row: (row.get('created_at', ''), row.get('id', '')), reverse=True)]
        return self

    @staticmethod
    def assert_consumed(parameters):
        if list(parameters):
            raise AssertionError('Unrecognized fixture query parameters')


def file_map(root):
    return {p.relative_to(root).as_posix(): sha256(p.read_bytes()).hexdigest()
            for p in root.rglob('*') if p.is_file()}


class ProjectFixture:
    """Saved approved source and result copies; never imports the target."""
    def __init__(self):
        self.temp = tempfile.TemporaryDirectory(prefix='d21-followup-engineering-')
        self.root = Path(self.temp.name)
        self.import_id = imported.IMPORT_ID
        for base in ('runtime/d15/imports', 'runtime/d16/environments',
                     'runtime/d17/planning', 'runtime/d20/supplemental'):
            source = ROOT / base / self.import_id
            destination = self.root / base / self.import_id
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copytree(source, destination)
        self.before_id = 'd18-31173c77b6d044238b60c3c959cce9bb'
        self.after_id = 'd18-81b8961535274d5590fd54475d3f5ad9'
        for job_id in (self.before_id, self.after_id):
            copy_fixture(self.root, job_id)
        worker = self.root / 'tools/d18_imported_tests/worker.py'
        worker.parent.mkdir(parents=True, exist_ok=True)
        worker.write_bytes((ROOT / 'tools/d18_imported_tests/worker.py').read_bytes())
        record = lp.read_json(self.root / 'runtime/d15/imports' / self.import_id / 'record.json')
        intent = lp.read_json(self.root / 'runtime/d15/imports' / self.import_id / 'intent.json')
        self.store = FixtureStore(intent['workspace'])
        self.subject_id = record['project_id']
        self.store.rows[self.subject_id] = {
            'id': self.subject_id, 'workspace': self.store.workspace, 'kind': 'project',
            'name': record['name'], 'revision': 'source-sha256:' + imported.SOURCE_SHA,
            'target': 'local-import:' + self.import_id, 'profile': lp.PROFILE,
            'identity_ref': self.import_id, 'notes': '', 'row_version': 1}

    def close(self):
        self.temp.cleanup()


class FollowupChecks(unittest.TestCase):
    def setUp(self):
        self.fixture = ProjectFixture()
        self.addCleanup(self.fixture.close)
        self.root, self.store = self.fixture.root, self.fixture.store
        self.subject_id = self.fixture.subject_id
        self.repo = fu.FollowupRepository(self.root, self.store)
        self.catalog = self.repo.catalog(self.subject_id)
        self.before = next(row for row in self.catalog['jobs'] if row['id'] == self.fixture.before_id)
        self.after = next(row for row in self.catalog['jobs'] if row['id'] == self.fixture.after_id)
        self.issue = next(row for row in self.catalog['issues'] if row.get('job_id') == self.before['id'])
        self.originals = file_map(self.root)

    def note_payload(self, **changes):
        value = {'subject_id': self.subject_id, 'subject_version': 1,
                 'issue_id': self.issue['id'], 'expected_issue_sha256': self.issue['sha256'],
                 'change_kind': 'platform', 'description': '工程样例：记录报告输出处理，仍需独立核验。',
                 'revision_ref': 'D21-engineering-example'}
        value.update(changes)
        return value

    def comparison_payload(self, **changes):
        value = {'subject_id': self.subject_id, 'subject_version': 1,
                 'baseline_job_id': self.before['id'], 'candidate_job_id': self.after['id'],
                 'expected_baseline_sha256': self.before['evidence_sha256'],
                 'expected_candidate_sha256': self.after['evidence_sha256'], 'repair_id': None}
        value.update(changes)
        return value

    def retest_payload(self, **changes):
        value = {'subject_id': self.subject_id, 'subject_version': 1,
                 'baseline_job_id': self.before['id'],
                 'expected_baseline_sha256': self.before['evidence_sha256'], 'repair_id': None}
        value.update(changes)
        return value

    def reject_unchanged(self, callback, code):
        previous = deepcopy(self.store.commands)
        files = file_map(self.root)
        with self.assertRaises(StoreError) as caught:
            callback()
        self.assertEqual(code, caught.exception.code)
        self.assertEqual(previous, self.store.commands)
        self.assertEqual(files, file_map(self.root))

    def edit_record(self, record_id, mutate, reseal=False):
        for key, (fingerprint, record) in self.store.commands.items():
            if record['id'] == record_id:
                altered = deepcopy(record)
                mutate(altered)
                if reseal:
                    altered = fu.seal({k: v for k, v in altered.items() if k != 'sha256'})
                self.store.commands[key] = (fingerprint, altered)
                return key
        self.fail('fixture record missing')

    def manager(self):
        manager = imported.ImportedTestManager(self.root, self.store)
        self.assertFalse(manager.has_active())
        return manager

    def test_saved_sources_report_issue_and_gap_inventory_are_preserved(self):
        self.assertTrue(self.before['evidence_ready'])
        self.assertTrue(self.after['evidence_ready'])
        self.assertEqual('platform_report', self.issue['kind'])
        self.assertFalse(self.before['report_available'])
        self.assertTrue(self.after['report_available'])
        self.assertEqual(27, len(self.before['cases']))
        self.assertTrue(self.catalog['gaps'])
        note = self.repo.repair(self.note_payload(description='工程登记：处理完成。'), 'd21-note-preserve')
        self.assertTrue(note['evidence_current'])
        self.assertEqual(self.catalog, self.repo.catalog(self.subject_id))
        self.assertEqual(self.issue, note['issue'])
        self.assertNotIn('closed', note)
        self.assertEqual(self.originals, file_map(self.root))
        self.assertEqual(1, len(self.repo.list(self.subject_id)['repairs']))

    def test_note_replay_conflict_and_concurrency_create_one_record(self):
        payload = self.note_payload()
        with ThreadPoolExecutor(max_workers=4) as pool:
            rows = list(pool.map(lambda _: self.repo.repair(payload, 'd21-note-concurrent'), range(4)))
        self.assertEqual(1, len({row['id'] for row in rows}))
        self.assertEqual(1, len(self.store.commands))
        self.reject_unchanged(lambda: self.repo.repair(self.note_payload(description='另一份工程说明'),
                              'd21-note-concurrent'), 'IDEMPOTENCY_CONFLICT')
        rows[0]['issue']['title'] = 'caller mutation'
        self.assertEqual(self.issue, self.repo.records(self.subject_id)[0]['issue'])

    def test_version_digest_fields_and_unknown_subject_reject_without_write(self):
        cases = [({'subject_version': True}, 'FOLLOWUP_VERSION'),
                 ({'subject_version': 2}, 'FOLLOWUP_STALE_SUBJECT'),
                 ({'expected_issue_sha256': '0' * 64}, 'FOLLOWUP_STALE_ISSUE'),
                 ({'issue_id': 'missing'}, 'FOLLOWUP_STALE_ISSUE'),
                 ({'subject_id': 'missing'}, 'FOLLOWUP_SUBJECT'),
                 ({'status': 'closed'}, 'FOLLOWUP_FIELDS'),
                 ({'description': ''}, 'FOLLOWUP_TEXT')]
        for changes, code in cases:
            with self.subTest(changes=changes):
                self.reject_unchanged(lambda: self.repo.repair(self.note_payload(**changes), 'd21-note-invalid'), code)

    def test_foreign_workspace_cannot_read_or_compare_records(self):
        comparison = self.repo.compare(self.comparison_payload(), 'd21-foreign-comparison')
        self.store.workspace = 'd21-other-workspace'
        self.reject_unchanged(lambda: self.repo.catalog(self.subject_id), 'FOLLOWUP_SUBJECT')
        self.reject_unchanged(lambda: self.repo.comparison(comparison['id']), 'FOLLOWUP_NOT_FOUND')

    def test_comparison_explains_report_recovery_and_keeps_old_result_and_gaps(self):
        note = self.repo.repair(self.note_payload(), 'd21-note-comparison')
        payload = self.comparison_payload(repair_id=note['id'])
        result = self.repo.compare(payload, 'd21-report-comparison')
        self.assertEqual(result, self.repo.compare(payload, 'd21-report-comparison'))
        self.assertEqual('report_recovered', result['analysis']['classification'])
        self.assertEqual(self.catalog['gaps'], result['remaining_gaps'])
        self.assertEqual(self.before, result['baseline'])
        self.assertEqual(self.after, result['candidate'])
        self.assertEqual(27, result['analysis']['summary']['shared'])
        self.assertEqual('error', result['baseline']['status'])
        report = self.repo.report(result['id']).decode('utf-8')
        for required in ('平台报告流程恢复', '不能说明目标业务缺陷已修复', note['id'],
                         self.before['id'], self.after['id'], '保留的覆盖缺口'):
            self.assertIn(required, report)
        self.assertEqual(self.originals, file_map(self.root))

    def test_same_reversed_foreign_or_stale_comparisons_are_refused(self):
        for changes, code in [
            ({'candidate_job_id': self.before['id'], 'expected_candidate_sha256': self.before['evidence_sha256']}, 'FOLLOWUP_RUN_ORDER'),
            ({'baseline_job_id': self.after['id'], 'candidate_job_id': self.before['id'],
              'expected_baseline_sha256': self.after['evidence_sha256'],
              'expected_candidate_sha256': self.before['evidence_sha256']}, 'FOLLOWUP_RUN_ORDER'),
            ({'candidate_job_id': 'd18-' + '1' * 32}, 'FOLLOWUP_STALE_RUN'),
            ({'expected_candidate_sha256': '0' * 64}, 'FOLLOWUP_STALE_RUN')]:
            with self.subTest(changes=changes):
                self.reject_unchanged(lambda: self.repo.compare(self.comparison_payload(**changes),
                                      'd21-invalid-comparison'), code)

    def test_unrelated_gap_note_cannot_bind_to_running_baseline(self):
        gap = self.catalog['gaps'][0]
        note = self.repo.repair(self.note_payload(issue_id=gap['id'], expected_issue_sha256=gap['sha256']), 'd21-gap-note')
        self.reject_unchanged(lambda: self.repo.compare(self.comparison_payload(repair_id=note['id']),
                              'd21-gap-comparison'), 'FOLLOWUP_REPAIR_BINDING')
        self.reject_unchanged(lambda: self.repo.retest(self.retest_payload(repair_id=note['id']),
                              'd21-gap-retest', Mock()), 'FOLLOWUP_REPAIR_BINDING')

    def test_changed_record_or_resealed_analysis_is_rejected(self):
        result = self.repo.compare(self.comparison_payload(), 'd21-tamper-comparison')
        baseline = deepcopy(self.store.commands)
        self.edit_record(result['id'], lambda row: row.update(notice='changed'))
        self.reject_unchanged(lambda: self.repo.records(self.subject_id), 'FOLLOWUP_RECORD_CHANGED')
        self.store.commands = deepcopy(baseline)
        self.edit_record(result['id'], lambda row: row['analysis'].update(classification='all_fixed'), reseal=True)
        self.reject_unchanged(lambda: self.repo.records(self.subject_id), 'FOLLOWUP_RECORD_CHANGED')

    def test_resealed_outer_record_cannot_hide_changed_nested_evidence(self):
        note = self.repo.repair(self.note_payload(), 'd21-inner-note')
        result = self.repo.compare(self.comparison_payload(repair_id=note['id']), 'd21-inner-comparison')
        unchanged = deepcopy(self.store.commands)
        mutations = [
            (note['id'], lambda row: row['issue'].update(title='changed nested issue')),
            (result['id'], lambda row: row['baseline'].update(evidence_sha256='0' * 64)),
            (result['id'], lambda row: row['candidate'].update(report_available=False)),
            (result['id'], lambda row: row['remaining_gaps'][0].update(title='changed nested gap'))]
        for record_id, mutation in mutations:
            with self.subTest(record_id=record_id, mutation=mutations.index((record_id, mutation))):
                self.store.commands = deepcopy(unchanged)
                self.edit_record(record_id, mutation, reseal=True)
                self.reject_unchanged(lambda: self.repo.records(self.subject_id), 'FOLLOWUP_RECORD_CHANGED')

    def test_missing_repair_or_resealed_wrong_association_is_rejected(self):
        note = self.repo.repair(self.note_payload(), 'd21-required-note')
        result = self.repo.compare(self.comparison_payload(repair_id=note['id']), 'd21-required-note-comparison')
        baseline = deepcopy(self.store.commands)
        self.store.commands.pop((self.store.workspace, 'd21-required-note'))
        self.reject_unchanged(lambda: self.repo.records(self.subject_id), 'FOLLOWUP_REPAIR_BINDING')
        self.store.commands = deepcopy(baseline)
        self.edit_record(result['id'], lambda row: row.update(repair_sha256='0' * 64), reseal=True)
        self.reject_unchanged(lambda: self.repo.records(self.subject_id), 'FOLLOWUP_REPAIR_BINDING')

    def test_missing_original_keeps_old_comparison_but_marks_sources_unverified(self):
        result = self.repo.compare(self.comparison_payload(), 'd21-missing-original')
        original = self.root / 'runtime/d18/jobs' / self.before['id'] / 'original/tests/junit.xml'
        original.unlink()
        current = self.repo.comparison(result['id'])
        self.assertFalse(current['evidence_current'])
        for key in ('sha256', 'baseline', 'candidate', 'analysis', 'remaining_gaps'):
            self.assertEqual(result[key], current[key])
        self.assertIn('不代表当前来源已核实', self.repo.report(result['id']).decode('utf-8'))
        self.reject_unchanged(lambda: self.repo.retest(self.retest_payload(), 'd21-missing-retest', Mock()), 'FOLLOWUP_STALE_RUN')

    def test_retest_persists_intent_before_admission_and_replays_one_task(self):
        manager = self.manager()
        payload = self.retest_payload()
        def assert_committed():
            intents = [row for row in self.repo.records(self.subject_id) if row['record_type'] == fu.RETEST]
            self.assertEqual(1, len(intents))
            self.assertEqual(3, len(manager.jobs))
        with patch.object(imported, 'require_execution'), patch.object(imported, 'probe_image'), \
                patch.object(imported.threading, 'Thread') as thread:
            thread.return_value.start.side_effect = assert_committed
            first = self.repo.retest(payload, 'd21-retest-replay', manager)
            replay = self.repo.retest(payload, 'd21-retest-replay', manager)
            self.assertEqual(first, replay)
            thread.assert_called_once()
            thread.return_value.start.assert_called_once()
        self.assertEqual(self.repo.derive_payload(self.before), first['link']['derived_payload'])
        link = self.repo.retest_link(first['link'])
        self.assertEqual(first['job']['id'], link['job_id'])
        self.assertEqual('queued', link['status'])
        self.assertEqual(self.originals, {k: v for k, v in file_map(self.root).items() if k in self.originals})

    def test_preparation_failure_preserves_intent_and_retry_uses_it(self):
        manager = self.manager()
        with patch.object(manager, 'inputs', side_effect=StoreError('ENGINEERING_PREPARATION', '工程条件未就绪')):
            with self.assertRaises(StoreError) as caught:
                self.repo.retest(self.retest_payload(), 'd21-retest-prepare', manager)
            self.assertEqual('ENGINEERING_PREPARATION', caught.exception.code)
        intent = next(row for row in self.repo.records(self.subject_id) if row['record_type'] == fu.RETEST)
        self.assertEqual('not_created', self.repo.retest_link(intent)['status'])
        self.assertEqual(2, len(manager.jobs))
        self.assertEqual(self.originals, file_map(self.root))
        with patch.object(imported, 'require_execution'), patch.object(imported, 'probe_image'), \
                patch.object(imported.threading, 'Thread') as thread:
            result = self.repo.retest(self.retest_payload(), 'd21-retest-prepare', manager)
            self.assertEqual(intent['id'], result['link']['id'])
            thread.assert_called_once()
        self.assertEqual(1, len(self.store.commands))

    def test_retest_condition_change_preserves_intent_and_does_not_admit(self):
        manager = self.manager()
        changed_binding = deepcopy(self.before)
        changed_binding['worker_sha256'] = '0' * 64
        with patch.object(manager, 'inputs', return_value=(None, None, None, changed_binding)), \
                patch.object(manager, 'admit') as admit:
            with self.assertRaises(StoreError) as caught:
                self.repo.retest(self.retest_payload(), 'd21-retest-conditions', manager)
            self.assertEqual('FOLLOWUP_RETEST_CONDITIONS_CHANGED', caught.exception.code)
            admit.assert_not_called()
        self.assertEqual(1, len(self.store.commands))
        self.assertEqual(self.originals, file_map(self.root))
        self.reject_unchanged(lambda: self.repo.retest(self.retest_payload(baseline_job_id=self.after['id'],
                              expected_baseline_sha256=self.after['evidence_sha256']), 'd21-retest-conditions', manager),
                              'IDEMPOTENCY_CONFLICT')

    def test_store_commit_failure_never_reaches_admission(self):
        manager = Mock()
        with patch.object(self.store, 'command', side_effect=StoreError('ENGINEERING_COMMIT', '工程提交失败')):
            self.reject_unchanged(lambda: self.repo.retest(self.retest_payload(), 'd21-retest-commit', manager), 'ENGINEERING_COMMIT')
        manager.inputs.assert_not_called()
        manager.admit.assert_not_called()

    def test_task_thread_preparation_failure_keeps_single_intent_and_task(self):
        manager = self.manager()
        with patch.object(imported, 'require_execution'), patch.object(imported, 'probe_image'), \
                patch.object(imported.threading, 'Thread') as thread:
            thread.return_value.start.side_effect = RuntimeError('engineering thread creation failure')
            with self.assertRaises(StoreError) as caught:
                self.repo.retest(self.retest_payload(), 'd21-thread-prepare', manager)
            self.assertEqual('IMPORTED_TEST_WORKER', caught.exception.code)
            replay = self.repo.retest(self.retest_payload(), 'd21-thread-prepare', manager)
            thread.assert_called_once()
            thread.return_value.start.assert_called_once()
        self.assertEqual('error', replay['job']['status'])
        self.assertEqual('worker_not_started', replay['job']['phase'])
        self.assertEqual('not_created', replay['job']['cleanup']['cleanup_state'])
        self.assertEqual(3, len(manager.jobs))
        self.assertEqual(1, len(self.store.commands))
        self.assertEqual(replay['job']['id'], self.repo.retest_link(replay['link'])['job_id'])

    def test_asset_gap_note_preserves_pending_scope_and_has_no_retest_target(self):
        catalog = self.repo.catalog('asset-a')
        self.assertIsNone(catalog['import_id'])
        self.assertEqual([], catalog['jobs'])
        self.assertTrue(catalog['gaps'])
        gap = catalog['gaps'][0]
        self.repo.repair(self.note_payload(subject_id='asset-a', issue_id=gap['id'],
                         expected_issue_sha256=gap['sha256']), 'd21-material-note')
        current = self.repo.list('asset-a')
        self.assertEqual(catalog, current['catalog'])
        self.assertEqual(1, len(current['repairs']))
        self.assertFalse(current['retest_availability']['ready'])
        self.reject_unchanged(lambda: self.repo.retest(self.retest_payload(subject_id='asset-a'),
                              'd21-material-retest', Mock()), 'FOLLOWUP_STALE_RUN')

    def test_retest_link_duplicate_or_changed_binding_is_refused(self):
        manager = self.manager()
        with patch.object(imported, 'require_execution'), patch.object(imported, 'probe_image'), \
                patch.object(imported.threading, 'Thread'):
            result = self.repo.retest(self.retest_payload(), 'd21-link-binding', manager)
        intent = result['link']
        event = deepcopy(manager.jobs[result['job']['id']])
        duplicate = deepcopy(event)
        duplicate['id'] = 'd18-' + '8' * 32
        other_folder = self.root / 'runtime/d18/jobs' / duplicate['id']
        other_folder.mkdir()
        def events(folder):
            if folder.name == event['id']:
                return deepcopy(event), 0, None
            if folder.name == duplicate['id']:
                return deepcopy(duplicate), 0, None
            return imported.event_state_original(folder)
        with patch.object(imported, 'event_state_original', imported.event_state, create=True), \
                patch.object(imported, 'event_state', side_effect=events):
            with self.assertRaises(StoreError) as caught:
                self.repo.retest_link(intent)
            self.assertEqual('FOLLOWUP_RETEST_DUPLICATE', caught.exception.code)
            duplicate['source_sha256'] = '0' * 64
            with self.assertRaises(StoreError) as caught:
                self.repo.retest_link(intent)
            self.assertEqual('FOLLOWUP_RETEST_BINDING', caught.exception.code)

    def test_routes_preserve_stop_gate_query_validation_and_body_bound(self):
        server = SimpleNamespace(root=self.root, store=self.store, execution_admission_lock=threading.RLock(), stopping=True)
        handler = SimpleNamespace(server=server, command='POST', read_body=Mock(return_value=self.note_payload()),
                                  send_json=Mock(), send_bytes=Mock())
        self.reject_unchanged(lambda: fu.followup_routes(handler, '/api/followups/repairs', {}, 'd21-route-stop'), 'STOPPING')
        handler.read_body.assert_called_once_with(maximum=16384)
        self.reject_unchanged(lambda: fu.followup_routes(handler, '/api/followups/repairs', {'extra': ['1']},
                              'd21-route-extra'), 'FOLLOWUP_QUERY')
        handler.command = 'GET'
        self.reject_unchanged(lambda: fu.followup_routes(handler, '/api/followups', {'subject_id': [self.subject_id, self.subject_id]},
                              'd21-route-many'), 'FOLLOWUP_QUERY')
        handler.send_json.assert_not_called()


def main():
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]
    folder = ROOT / 'runtime/d21/followup-checks' / stamp
    folder.mkdir(parents=True, exist_ok=False)
    output = io.StringIO()
    code_files = (Path(__file__), working_path(ROOT, 'product_console/followups.py'), working_path(ROOT, 'product_console/followup_evidence.py'))
    before = {str(path.relative_to(ROOT)): sha256(path.read_bytes()).hexdigest() for path in code_files}
    names = sys.argv[1:]
    suite = (unittest.defaultTestLoader.loadTestsFromNames(['FollowupChecks.' + name for name in names], sys.modules[__name__])
             if names else unittest.defaultTestLoader.loadTestsFromTestCase(FollowupChecks))
    result = unittest.TextTestRunner(stream=output, verbosity=2).run(suite)
    after = {str(path.relative_to(ROOT)): sha256(path.read_bytes()).hexdigest() for path in code_files}
    (folder / 'checks.log').write_text(output.getvalue(), encoding='utf-8')
    receipt = {'schema': 'd21-followup-engineering-checks/v1', 'created_at': datetime.now(timezone.utc).isoformat(),
               'tests': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),
               'passed': result.wasSuccessful() and before == after, 'selected_tests': names or 'all',
               'code_unchanged_during_checks': before == after,
               'mode': 'disposable source copies and serialized FakeStore; no project execution',
               'limitations': ['FixtureStore models transaction serialization, not PostgreSQL behavior.',
                              'Task threads are intercepted before start; actual lifecycle acceptance is separate.'],
               'files_before': before, 'files': after}
    (folder / 'result.json').write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(output.getvalue())
    print(json.dumps({'receipt': str(folder.relative_to(ROOT)), **receipt}, ensure_ascii=False))
    return 0 if receipt['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
