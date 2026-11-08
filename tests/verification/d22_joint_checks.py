# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D22 joint delivery checks on disposable copies and a serialized store model.

No service, live database, project execution, or external request is used.
"""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import base64
import json
from pathlib import Path
import sys
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch
import uuid
import zipfile
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import followups as fu
from product_console import material_review_plans as mp
from product_console import joint_delivery as jd
from product_console import local_projects as lp
from product_console.store import StoreError
from verification.d19_analysis_checks import material
from verification.d21_followup_checks import ProjectFixture, FixtureStore, file_map
from verification.d21_evidence_checks import copy_fixture


class SerializedStore(FixtureStore):
    """Serialize fixture connections; actual database isolation is separate."""
    def __enter__(self):
        self.lock.acquire()
        return self

    def __exit__(self, *_):
        self.lock.release()
        return False

    def execute(self, statement, values):
        if statement == 'SELECT pg_advisory_xact_lock(hashtextextended(%s,0))':
            if values != ('joint-delivery:' + self.workspace,):
                raise AssertionError('Unexpected workspace lock binding')
            return self
        return super().execute(statement, values)


class JointFixture(ProjectFixture):
    def __init__(self):
        super().__init__()
        # Add the accepted D21 run and its actual frozen producer originals.
        self.after_id = 'd18-501c189592d74128baea77ed8a051997'
        copy_fixture(self.root, self.after_id)
        original = self.store
        self.store = SerializedStore(original.workspace)
        self.store.rows = deepcopy(original.rows)
        self.material_repo = mp.MaterialReviewPlanRepository(self.store, self.root)
        self.plan = self.material_repo.create({'subject_id': 'asset-a', 'subject_version': 1,
            'materials': [material('工程样例：本环境角色与权限应复核。\n工程样例：备份与恢复措施尚待证明。\n')]},
            'd22-fixture-material')
        self.confirmation = self.material_repo.confirm(self.plan['id'],
            {'expected_plan_sha256': self.plan['integrity_sha256'],
             'decisions': [{'candidate_id': row['id'], 'choice': 'defer', 'note': '工程样例：保留待核。'}
                           for row in self.plan['analysis']['candidates']]}, 'd22-fixture-confirmation')

    def comparison(self):
        repo = fu.FollowupRepository(self.root, self.store)
        catalog = repo.catalog(self.subject_id)
        before = next(row for row in catalog['jobs'] if row['id'] == self.before_id)
        after = next(row for row in catalog['jobs'] if row['id'] == self.after_id)
        return repo.compare({'subject_id': self.subject_id, 'subject_version': 1,
            'baseline_job_id': before['id'], 'candidate_job_id': after['id'],
            'expected_baseline_sha256': before['evidence_sha256'],
            'expected_candidate_sha256': after['evidence_sha256'], 'repair_id': None}, 'd22-fixture-comparison')


class JointChecks(unittest.TestCase):
    def setUp(self):
        self.fixture = JointFixture()
        self.addCleanup(self.fixture.close)
        self.root, self.store = self.fixture.root, self.fixture.store
        self.repo = jd.JointDeliveryRepository(self.root, self.store)
        self.selection = {'quality': {'subject_id': self.fixture.subject_id,
            'job_id': self.fixture.after_id, 'comparison_id': None},
            'material': {'subject_id': 'asset-a', 'plan_id': self.fixture.plan['id'],
                         'confirmation_id': self.fixture.confirmation['id']}}
        self.original_files, self.original_commands = file_map(self.root), deepcopy(self.store.commands)

    def payload(self, selection=None, title='D22 工程联合交付'):
        selection = deepcopy(self.selection if selection is None else selection)
        preview = self.repo.preview(selection)
        return {'title': title, 'selection': selection, 'expected_preview_sha256': preview['sha256']}

    def create(self, key='d22-engineering-delivery', selection=None, title='D22 工程联合交付'):
        return self.repo.create(self.payload(selection, title), key)

    def reject(self, callback, code=None):
        commands, files = deepcopy(self.store.commands), file_map(self.root)
        with self.assertRaises(StoreError) as caught:
            callback()
        if code:
            self.assertEqual(code, caught.exception.code)
        self.assertEqual(commands, self.store.commands)
        self.assertEqual(files, file_map(self.root))

    def material_note(self):
        repo = fu.FollowupRepository(self.root, self.store)
        gap = repo.catalog('asset-a')['gaps'][0]
        return repo.repair({'subject_id': 'asset-a', 'subject_version': 1,
            'issue_id': gap['id'], 'expected_issue_sha256': gap['sha256'],
            'change_kind': 'documentation', 'description': '工程跟进说明，材料仍待核实。',
            'revision_ref': 'd22-engineering-note'}, 'd22-material-note')

    def mutate_saved(self, record_id, mutation, reseal=False):
        for key, (fingerprint, value) in self.store.commands.items():
            if value.get('id') == record_id:
                changed = deepcopy(value)
                mutation(changed)
                if reseal:
                    changed = fu.seal({k: v for k, v in changed.items() if k != 'sha256'})
                self.store.commands[key] = (fingerprint, changed)
                return
        self.fail('record missing in fixture')

    def test_preview_keeps_separate_sources_versions_counts_and_gaps(self):
        comparison = self.fixture.comparison()
        self.selection['quality']['comparison_id'] = comparison['id']
        preview = self.repo.preview(self.selection)
        self.assertEqual('separate_objects', preview['relation']['kind'])
        self.assertIs(preview['relation']['same_target_verified'], False)
        self.assertNotEqual(preview['quality']['subject']['id'], preview['material']['subject']['id'])
        self.assertEqual(27, preview['quality']['run']['summary']['passed'])
        self.assertEqual('0.13.0rc1', preview['quality']['run']['producer_version'])
        self.assertEqual('report_recovered', preview['quality']['comparison']['analysis']['classification'])
        self.assertEqual('error', preview['quality']['comparison']['baseline']['status'])
        self.assertEqual(self.fixture.plan, preview['material']['plan'])
        self.assertEqual(self.fixture.confirmation, preview['material']['confirmation'])
        self.assertTrue(preview['quality']['gaps'])
        self.assertTrue(preview['material']['gaps'])
        self.assertTrue(preview['limitations'])
        self.assertTrue(fu.valid_seal(preview))
        self.assertNotIn('score', preview)
        self.assertNotIn('passed', preview)
        self.assertEqual(self.original_files, file_map(self.root))

    def test_one_sided_selections_explicitly_preserve_missing_side(self):
        for side, kind, missing in [('quality', 'quality_only', 'material_not_selected'),
                                    ('material', 'material_only', 'quality_not_selected')]:
            selection = {key: deepcopy(value) if key == side else None for key, value in self.selection.items()}
            preview = self.repo.preview(selection)
            self.assertEqual(kind, preview['relation']['kind'])
            self.assertFalse(preview['relation']['same_target_verified'])
            self.assertIn(missing, {row['id'] for row in preview['missing']})
            record = self.create('d22-one-side-' + side, selection)
            self.assertEqual(preview, record['projection'])
            self.assertTrue(record['source_current'])

    def test_missing_optional_comparison_and_confirmation_remain_visible(self):
        self.selection['material']['confirmation_id'] = None
        preview = self.repo.preview(self.selection)
        self.assertEqual({'comparison_not_selected', 'confirmation_not_selected'}, {row['id'] for row in preview['missing']})
        self.assertIsNone(preview['quality']['comparison'])
        self.assertIsNone(preview['material']['confirmation'])
        self.assertTrue(preview['material']['gaps'])

    def test_invalid_selection_fields_and_subject_kinds_are_refused(self):
        for selection in ({'quality': None, 'material': None}, {'quality': self.selection['quality']},
                          {**self.selection, 'score': 100}, {**self.selection, 'quality': False}):
            self.reject(lambda: self.repo.preview(selection), 'DELIVERY_SELECTION')
        selected = deepcopy(self.selection)
        selected['quality']['subject_id'] = 'asset-a'
        self.reject(lambda: self.repo.preview(selected), 'DELIVERY_SUBJECT_KIND')
        selected = deepcopy(self.selection)
        selected['material']['subject_id'] = self.fixture.subject_id
        self.reject(lambda: self.repo.preview(selected), 'DELIVERY_SUBJECT_KIND')

    def test_material_plan_and_confirmation_must_belong_to_selected_asset_and_plan(self):
        selected = deepcopy(self.selection)
        selected['material']['subject_id'] = 'asset-b'
        self.reject(lambda: self.repo.preview(selected), 'DELIVERY_MATERIAL_BINDING')
        another = self.fixture.material_repo.create({'subject_id': 'asset-a', 'subject_version': 1,
            'materials': [material('工程样例：角色与权限待核。')]}, 'd22-another-plan')
        selected = deepcopy(self.selection)
        selected['material']['plan_id'] = another['id']
        self.reject(lambda: self.repo.preview(selected), 'DELIVERY_CONFIRMATION_BINDING')

    def test_quality_run_and_comparison_candidate_must_match_selected_project(self):
        selected = deepcopy(self.selection)
        selected['quality']['job_id'] = 'd18-' + '1' * 32
        self.reject(lambda: self.repo.preview(selected), 'DELIVERY_RUN_EVIDENCE')
        other = deepcopy(self.store.rows[self.fixture.subject_id])
        other.update(id='project-b', target='engineering-other-project',
                     profile='engineering-other-profile', identity_ref='engineering-other-project')
        self.store.rows['project-b'] = other
        selected = deepcopy(self.selection)
        selected['quality']['subject_id'] = 'project-b'
        self.reject(lambda: self.repo.preview(selected), 'DELIVERY_RUN_EVIDENCE')
        comparison = self.fixture.comparison()
        self.assertEqual('0.13.0rc1', comparison['candidate']['producer_version'])
        self.assertEqual(self.fixture.after_id, comparison['candidate']['id'])
        selected = deepcopy(self.selection)
        selected['quality'].update(job_id=self.fixture.before_id, comparison_id=comparison['id'])
        self.reject(lambda: self.repo.preview(selected), 'DELIVERY_COMPARISON_BINDING')

    def test_preview_changed_by_new_note_cannot_be_saved_as_old_preview(self):
        payload = self.payload()
        old_preview = self.repo.preview(self.selection)
        note = self.material_note()
        current = self.repo.preview(self.selection)
        self.assertNotEqual(old_preview['sha256'], current['sha256'])
        self.assertEqual(old_preview['material']['gaps'], current['material']['gaps'])
        self.assertIn(note['id'], {row['id'] for row in current['material']['repairs']})
        self.reject(lambda: self.repo.create(payload, 'd22-stale-preview'), 'DELIVERY_PREVIEW_CHANGED')

    def test_same_key_replay_conflict_and_concurrency_store_one_delivery(self):
        selection = {'quality': None, 'material': deepcopy(self.selection['material'])}
        payload = self.payload(selection)
        with ThreadPoolExecutor(max_workers=4) as pool:
            values = list(pool.map(lambda _: self.repo.create(payload, 'd22-concurrent-delivery'), range(4)))
        self.assertEqual(1, len({row['id'] for row in values}))
        self.assertEqual(1, len(self.repo.list()))
        self.assertTrue(all(row == values[0] for row in values))
        changed = {**payload, 'title': '另一份工程标题'}
        self.reject(lambda: self.repo.create(changed, 'd22-concurrent-delivery'), 'IDEMPOTENCY_CONFLICT')

    def test_commit_failure_has_no_delivery_record_or_filesystem_artifacts(self):
        payload = self.payload()
        def failed_commit(key, action, body, operation):
            with self.store.lock:
                proposed = operation(self.store)
                self.assertEqual(jd.TYPE, proposed['record_type'])
                self.assertTrue(proposed['package_b64'])
                raise StoreError('ENGINEERING_COMMIT_FAILURE', '工程提交失败')
        with patch.object(self.store, 'command', side_effect=failed_commit):
            self.reject(lambda: self.repo.create(payload, 'd22-commit-failure'), 'ENGINEERING_COMMIT_FAILURE')
        self.assertEqual([], self.repo.list())
        self.assertEqual(self.original_commands, self.store.commands)

    def test_saved_downloads_are_stable_and_keep_original_member_bytes(self):
        comparison = self.fixture.comparison()
        self.selection['quality']['comparison_id'] = comparison['id']
        record = self.create()
        self.assertEqual('0.13.0rc1', record['projection']['quality']['run']['producer_version'])
        report = self.repo.artifact(record['id'], 'report')
        package = self.repo.artifact(record['id'], 'package')
        self.assertEqual(record['report_sha256'], sha256(report).hexdigest())
        self.assertEqual(record['package_sha256'], sha256(package).hexdigest())
        with zipfile.ZipFile(BytesIO(package)) as archive:
            self.assertEqual(report, archive.read('index.html'))
            self.assertEqual(record['projection'], json.loads(archive.read('delivery.json'))['projection'])
            self.assertEqual(self.fixture.plan, json.loads(archive.read('material/plan.json')))
            self.assertEqual(self.fixture.plan['materials'][0]['content'].encode('utf-8'), archive.read('material/materials/material-001.txt'))
            self.assertEqual(self.fixture.confirmation, json.loads(archive.read('material/confirmation.json')))
            self.assertEqual(comparison['sha256'], json.loads(archive.read('followup/comparison.json'))['sha256'])
            original = self.root / 'runtime/d18/jobs' / self.fixture.after_id / 'customer.zip'
            with zipfile.ZipFile(original) as source:
                for name in source.namelist():
                    self.assertEqual(source.read(name), archive.read('quality/current/' + name))
        self.material_note()
        self.assertFalse(self.repo.detail(record['id'])['source_current'])
        self.assertEqual(report, self.repo.artifact(record['id'], 'report'))
        self.assertEqual(package, self.repo.artifact(record['id'], 'package'))
        self.assertEqual(self.original_files, file_map(self.root))

    def test_lost_quality_original_retains_snapshot_download_and_replay(self):
        payload = self.payload()
        record = self.repo.create(payload, 'd22-lost-source')
        package = self.repo.artifact(record['id'], 'package')
        (self.root / 'runtime/d18/jobs' / self.fixture.after_id / 'original/tests/junit.xml').unlink()
        current = self.repo.detail(record['id'])
        self.assertFalse(current['source_current'])
        self.assertEqual(record['projection'], current['projection'])
        self.assertEqual(record['sha256'], current['sha256'])
        self.assertEqual(package, self.repo.artifact(record['id'], 'package'))
        replay = self.repo.create(payload, 'd22-lost-source')
        self.assertEqual(current, replay)
        self.assertEqual(1, len(self.repo.list()))
        self.reject(lambda: self.repo.create(payload, 'd22-lost-new-record'), 'DELIVERY_RUN_EVIDENCE')

    def test_changed_material_original_marks_source_stale_but_preserves_old_package(self):
        selection = {'quality': None, 'material': deepcopy(self.selection['material'])}
        record = self.create(selection=selection)
        package = self.repo.artifact(record['id'], 'package')
        self.mutate_saved(self.fixture.plan['id'], lambda row: row['materials'][0].update(content='变动后的工程材料'))
        current = self.repo.detail(record['id'])
        self.assertFalse(current['source_current'])
        self.assertEqual(record['projection'], current['projection'])
        self.assertEqual(package, self.repo.artifact(record['id'], 'package'))

    def test_report_escapes_provided_text_while_json_preserves_text_as_data(self):
        title = '<em>工程标题</em> & "引用"'
        selection = {'quality': None, 'material': deepcopy(self.selection['material'])}
        record = self.create(selection=selection, title=title)
        html = self.repo.artifact(record['id'], 'report').decode('utf-8')
        self.assertNotIn('<em>工程标题</em>', html)
        self.assertIn('&lt;em&gt;工程标题&lt;/em&gt;', html)
        with zipfile.ZipFile(BytesIO(self.repo.artifact(record['id'], 'package'))) as archive:
            self.assertEqual(title, json.loads(archive.read('delivery.json'))['title'])

    def test_actual_package_rejects_internal_path_in_additional_json(self):
        payload = self.payload()
        original = self.repo.source_files
        def extra_json(projection):
            files = original(projection)
            files['quality/current/engineering-reference.json'] = lp.encoded({'reference': 'C:/Users/example/engineering-only.txt'})
            return files
        with patch.object(self.repo, 'source_files', side_effect=extra_json):
            self.reject(lambda: self.repo.create(payload, 'd22-package-path'), 'JOINT_DELIVERY_EXPORT')
        self.assertEqual([], self.repo.list())

    def test_changed_stored_artifact_or_nested_projection_is_rejected(self):
        selection = {'quality': None, 'material': deepcopy(self.selection['material'])}
        record = self.create(selection=selection)
        original = deepcopy(self.store.commands)
        self.mutate_saved(record['id'], lambda row: row.update(report_b64='Y2hhbmdlZA=='), reseal=True)
        self.reject(lambda: self.repo.artifact(record['id'], 'report'), 'DELIVERY_RECORD_INTEGRITY')
        self.store.commands = deepcopy(original)
        self.mutate_saved(record['id'], lambda row: row['projection']['material']['gaps'][0].update(title='changed gap'), reseal=True)
        self.reject(lambda: self.repo.detail(record['id']), 'DELIVERY_RECORD_INTEGRITY')

    def test_resealed_package_members_must_match_unchanged_projection(self):
        self.material_note()
        record = self.create('d22-source-bound-package')
        package = self.repo.artifact(record['id'], 'package')
        saved_commands = deepcopy(self.store.commands)
        with zipfile.ZipFile(BytesIO(package)) as archive:
            originals = {name: archive.read(name) for name in archive.namelist()}
            metadata = {entry.filename: entry for entry in archive.infolist()}
        cases = ('material/materials/material-001.txt', 'followup/repairs.json',
                 'quality/current/original/tests/junit.xml')
        for selected in cases:
            with self.subTest(member=selected):
                members = deepcopy(originals)
                if selected.endswith('.txt'):
                    members[selected] += '\n工程负例：与保存时材料不同。\n'.encode('utf-8')
                elif selected.endswith('repairs.json'):
                    notes = json.loads(members[selected])
                    note = notes['material'][0]
                    note['description'] = '工程负例：与保存时处理说明不同。'
                    notes['material'][0] = fu.seal({key: value for key, value in note.items() if key != 'sha256'})
                    members[selected] = lp.encoded(notes)
                else:
                    document = ElementTree.fromstring(members[selected])
                    case = document.find('.//testcase')
                    self.assertIsNotNone(case)
                    case.set('name', case.get('name') + '_engineering_changed')
                    members[selected] = ElementTree.tostring(document, encoding='utf-8', xml_declaration=True)
                    # Repair the embedded quality manifest too, so source_refs
                    # must detect the changed original even after this repair.
                    name = 'quality/current/manifest.json'
                    manifest = json.loads(members[name])
                    relative = selected.removeprefix('quality/current/')
                    entry = next(row for row in manifest['files'] if row['path'] == relative)
                    entry.update(sha256=sha256(members[selected]).hexdigest(), bytes=len(members[selected]))
                    members[name] = lp.encoded(manifest)
                outer = json.loads(members['manifest.json'])
                for entry in outer['files']:
                    raw = members[entry['path']]
                    entry.update(sha256=sha256(raw).hexdigest(), bytes=len(raw))
                members['manifest.json'] = lp.encoded(outer)
                output = BytesIO()
                with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
                    for name, raw in members.items():
                        archive.writestr(metadata[name], raw)
                altered = output.getvalue()
                with zipfile.ZipFile(BytesIO(altered)) as archive:
                    for entry in json.loads(archive.read('manifest.json'))['files']:
                        raw = archive.read(entry['path'])
                        self.assertEqual(entry['sha256'], sha256(raw).hexdigest())
                        self.assertEqual(entry['bytes'], len(raw))
                    self.assertEqual(record['projection'], json.loads(archive.read('delivery.json'))['projection'])
                self.store.commands = deepcopy(saved_commands)
                self.mutate_saved(record['id'], lambda row: row.update(
                    package_b64=base64.b64encode(altered).decode('ascii'),
                    package_sha256=sha256(altered).hexdigest()), reseal=True)
                stored = self.store.commands[(self.store.workspace, 'd22-source-bound-package')][1]
                self.assertTrue(fu.valid_seal(stored))
                self.assertEqual(record['projection'], stored['projection'])
                self.reject(lambda: self.repo.artifact(record['id'], 'package'), 'DELIVERY_RECORD_INTEGRITY')
                self.reject(lambda: self.repo.detail(record['id']), 'DELIVERY_RECORD_INTEGRITY')

    def test_workspace_isolation_and_artifact_kind_are_enforced(self):
        selection = {'quality': None, 'material': deepcopy(self.selection['material'])}
        record = self.create(selection=selection)
        self.reject(lambda: self.repo.artifact(record['id'], 'other'), 'DELIVERY_ARTIFACT')
        self.store.workspace = 'd22-other-workspace'
        self.assertEqual([], self.repo.list())
        self.reject(lambda: self.repo.detail(record['id']), 'DELIVERY_NOT_FOUND')
        self.reject(lambda: self.repo.artifact(record['id'], 'package'), 'DELIVERY_NOT_FOUND')

    def test_options_only_offer_selected_subjects_and_leave_unselected_side_empty(self):
        self.assertEqual({'quality': None, 'material': None}, self.repo.options())
        choices = self.repo.options(self.fixture.subject_id, 'asset-a')
        self.assertEqual(self.fixture.subject_id, choices['quality']['catalog']['subject']['id'])
        self.assertEqual('asset-a', choices['material']['catalog']['subject']['id'])
        self.assertEqual([self.fixture.plan['id']], [row['plan']['id'] for row in choices['material']['plans']])
        self.assertEqual([self.fixture.confirmation], choices['material']['plans'][0]['confirmations'])

    def test_routes_preserve_stop_gate_query_validation_and_body_limit(self):
        server = SimpleNamespace(root=self.root, store=self.store, execution_admission_lock=threading.RLock(), stopping=True)
        handler = SimpleNamespace(server=server, command='POST', read_body=Mock(return_value=self.selection),
                                  send_json=Mock(), send_bytes=Mock())
        for path in ('/api/joint-deliveries/preview', '/api/joint-deliveries'):
            self.reject(lambda: jd.joint_delivery_routes(handler, path, {}, 'd22-route-stopped'), 'STOPPING')
        self.assertTrue(all(call.kwargs == {'maximum': 16384} for call in handler.read_body.call_args_list))
        handler.command = 'GET'
        self.reject(lambda: jd.joint_delivery_routes(handler, '/api/joint-deliveries/options',
            {'quality_subject_id': [self.fixture.subject_id, self.fixture.subject_id]}, 'd22-route-query'), 'DELIVERY_QUERY')
        handler.send_json.assert_not_called()


def main():
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]
    folder = ROOT / 'runtime/d22/checks' / stamp
    folder.mkdir(parents=True, exist_ok=False)
    paths = [Path(__file__), working_path(ROOT, 'product_console/joint_delivery.py'), working_path(ROOT, 'product_console/joint_delivery_export.py')]
    before = {path.relative_to(ROOT).as_posix(): sha256(path.read_bytes()).hexdigest() for path in paths}
    names = sys.argv[1:]
    suite = (unittest.defaultTestLoader.loadTestsFromNames(['JointChecks.' + name for name in names], sys.modules[__name__])
             if names else unittest.defaultTestLoader.loadTestsFromTestCase(JointChecks))
    # Write progress as it occurs so long source-copy runs remain reviewable.
    with (folder / 'checks.log').open('x', encoding='utf-8', buffering=1) as output:
        result = unittest.TextTestRunner(stream=output, verbosity=2).run(suite)
    after = {path.relative_to(ROOT).as_posix(): sha256(path.read_bytes()).hexdigest() for path in paths}
    receipt = {'schema': 'd22-joint-engineering-checks/v1', 'created_at': datetime.now(timezone.utc).isoformat(),
        'tests': result.testsRun, 'failures': len(result.failures), 'errors': len(result.errors),
        'passed': result.wasSuccessful() and before == after, 'selected_tests': names or 'all',
        'code_unchanged_during_checks': before == after, 'files_before': before, 'files': after,
        'service_actions': 0, 'target_executions': 0, 'external_requests': 0,
        'limitations': ['SerializedStore is an engineering transaction model; it does not validate PostgreSQL locking.',
                       'Historical project originals are copied as data; no target code is executed.']}
    (folder / 'result.json').write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(json.dumps({'receipt': folder.relative_to(ROOT).as_posix(), **receipt}, ensure_ascii=False))
    if not result.wasSuccessful():
        print((folder / 'checks.log').read_text(encoding='utf-8'))
    return 0 if receipt['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
