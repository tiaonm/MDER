# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline material-review contracts using disposable engineering fixtures.

No customer material, live database, network, or target action is used.
The fixture does not establish a formal finding or independent review.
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
import sys
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import material_reviews as mr
from product_console.store import StoreError, canonical


class FixtureStore:
    """Models transaction serialization, not a live database or its isolation."""
    def __init__(self, workspace='engineering-workspace'):
        self.workspace = workspace
        self.lock = threading.RLock()
        self.commands = {}
        self.rows = {
            'asset-a': {'id': 'asset-a', 'workspace': workspace, 'kind': 'asset_group',
                'name': '工程样例资产', 'revision': '样例版本', 'target': '样例范围',
                'profile': '样例形态', 'identity_ref': '', 'notes': '', 'row_version': 1},
            'asset-b': {'id': 'asset-b', 'workspace': workspace, 'kind': 'asset_group',
                'name': '工程样例资产 B', 'revision': '样例版本 B', 'target': '样例范围 B',
                'profile': '样例形态', 'identity_ref': '', 'notes': '', 'row_version': 1},
        }

    def subjects(self):
        return deepcopy([row for row in self.rows.values() if row['workspace'] == self.workspace])

    def _subject(self, db, subject_id):
        row = self.rows.get(subject_id)
        if not row or row['workspace'] != self.workspace:
            raise StoreError('SUBJECT_NOT_FOUND', '工程夹具中不存在对象', 404)
        return deepcopy(row)

    def command(self, key, action, payload, operation):
        fingerprint = canonical([action, payload])
        with self.lock:
            entry = (self.workspace, key)
            if entry in self.commands:
                prior, result = self.commands[entry]
                if prior != fingerprint:
                    raise StoreError('IDEMPOTENCY_CONFLICT', '请求标识已用于其他内容', 409)
                return deepcopy(result)
            result = operation(self)
            self.commands[entry] = (fingerprint, deepcopy(result))
            return deepcopy(result)

    def connect(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def execute(self, statement, values):
        if statement.startswith('SELECT row_version FROM subjects WHERE workspace='):
            return self
        if not statement.startswith('SELECT response FROM commands WHERE workspace='):
            raise AssertionError('Unexpected engineering fixture query')
        workspace, record_type = values[:2]
        response_id = values[2] if len(values) == 3 else None
        entries = [deepcopy(value) for (ws, _), (_, value) in self.commands.items()
                   if ws == workspace and value.get('record_type') == record_type
                   and (response_id is None or value.get('id') == response_id)]
        self.selected = [{'response': value} for value in entries]
        return self

    def fetchall(self):
        return deepcopy(self.selected)


def files(folder):
    return {p.relative_to(folder).as_posix(): sha256(p.read_bytes()).hexdigest()
            for p in folder.rglob('*') if p.is_file()}


class MaterialReviewChecks(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='d19-material-review-fixture-')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.store = FixtureStore()
        self.repo = mr.MaterialReviewRepository(self.store, self.root)

    def payload(self, **changes):
        value = {'subject_id': 'asset-a', 'subject_version': 1,
            'scope': '工程样例的人工材料记录范围',
            'materials': [{'title': '样例材料', 'source': '工程夹具', 'description': '样例声明，未核实'}],
            'basis': ['工程样例依据，待核'], 'pending': ['需核对样例材料'],
            'gaps': ['样例覆盖范围待补充']}
        value.update(changes)
        return value

    def create(self, key='engineering-request-001', **changes):
        return self.repo.create(self.payload(**changes), key)

    def assert_rejected_without_changes(self, action):
        before = files(self.root)
        stored = deepcopy(self.store.commands)
        with self.assertRaises(StoreError):
            action()
        self.assertEqual(before, files(self.root))
        self.assertEqual(stored, self.store.commands)

    def test_separate_asset_material_review_round_trip(self):
        review = self.create()
        self.assertEqual('asset_group', review['subject']['kind'])
        self.assertEqual('asset-a', review['subject']['id'])
        self.assertEqual(1, review['subject']['row_version'])
        for field in ('scope', 'materials', 'basis', 'pending', 'gaps'):
            self.assertEqual(self.payload()[field], review[field])
        self.assertTrue(review['system_gaps'])
        self.assertTrue(review['disclaimer'])
        self.assertNotIn(str(self.root), json.dumps(review, ensure_ascii=False))
        restored = mr.MaterialReviewRepository(self.store, self.root)
        self.assertEqual(review, restored.detail(review['id']))
        self.assertIn(review, restored.list('asset-a'))
        self.assertNotIn(review, restored.list('asset-b'))

    def test_empty_material_and_basis_preserve_gaps(self):
        review = self.create(materials=[], basis=[], pending=[], gaps=[])
        self.assertEqual([], review['materials'])
        self.assertEqual([], review['basis'])
        self.assertTrue(review['system_gaps'])
        text = json.dumps(review, ensure_ascii=False)
        self.assertNotIn('已确认通过', text)
        self.assertNotIn('已完成验证', text)
        self.assertNotIn('verified', text.lower())

    def test_user_statement_is_not_promoted_to_fact(self):
        review = self.create(materials=[{'title': '工程样例', 'source': '用户陈述',
            'description': '全部通过并已确认'}], basis=[], pending=[], gaps=[])
        self.assertTrue(review['system_gaps'])
        self.assertTrue(review['disclaimer'])
        self.assertEqual('全部通过并已确认', review['materials'][0]['description'])
        self.assertNotIn('conclusion', review)

    def test_unknown_fields_rejected_without_writes(self):
        payload = self.payload(extra='unexpected')
        self.assert_rejected_without_changes(lambda: self.repo.create(payload, 'engineering-request-001'))
        payload = self.payload()
        payload['materials'][0]['unexpected'] = 'extra'
        self.assert_rejected_without_changes(lambda: self.repo.create(payload, 'engineering-request-002'))

    def test_invalid_types_and_limits_rejected_without_writes(self):
        for change in ({'subject_version': True}, {'subject_version': '1'}, {'subject_version': 0},
                       {'scope': None}, {'materials': {}}, {'basis': [1]},
                       {'pending': 'not an array'}, {'gaps': [None]},
                       {'scope': 'x' * 4001}, {'basis': ['x'] * 31},
                       {'materials': [{'title': 'x', 'source': 'y', 'description': 'z'}] * 21},
                       {'materials': [{'title': 1, 'source': 'x', 'description': 'y'}]},
                       {'materials': [{'title': 'x', 'source': 'y'}]}):
            with self.subTest(change=change):
                self.assert_rejected_without_changes(lambda: self.repo.create(self.payload(**change), 'engineering-request-003'))

    def test_asset_version_conflict_and_missing_subject_rejected(self):
        for change in ({'subject_id': 'absent'}, {'subject_version': 2}):
            with self.subTest(change=change):
                self.assert_rejected_without_changes(lambda: self.repo.create(self.payload(**change), 'engineering-request-004'))
        self.store.rows['asset-a']['kind'] = 'project'
        self.assert_rejected_without_changes(lambda: self.create(key='engineering-request-007'))

    def test_old_snapshot_retains_version_after_registration_changes(self):
        old = self.create()
        self.store.rows['asset-a']['row_version'] = 2
        self.store.rows['asset-a']['name'] = '新登记名称'
        self.assertEqual(old, self.repo.detail(old['id']))
        self.assert_rejected_without_changes(lambda: self.create(key='engineering-request-008'))
        updated = self.create(key='engineering-request-009', subject_version=2)
        self.assertEqual(1, old['subject']['row_version'])
        self.assertEqual(2, updated['subject']['row_version'])
        self.assertNotEqual(old['id'], updated['id'])

    def test_workspace_isolation_for_creation_and_readback(self):
        review = self.create()
        self.store.rows['asset-a']['workspace'] = 'another-workspace'
        self.assert_rejected_without_changes(lambda: self.create(key='engineering-request-005'))
        another = FixtureStore('another-workspace')
        another.commands = self.store.commands
        other_repo = mr.MaterialReviewRepository(another, self.root)
        self.assert_rejected_without_changes(lambda: other_repo.detail(review['id']))

    def test_same_key_replays_and_changed_payload_is_rejected(self):
        first = self.create()
        prior = files(self.root)
        self.assertEqual(first, self.create())
        self.assertEqual(prior, files(self.root))
        self.assert_rejected_without_changes(lambda: self.create(scope='工程样例的其他范围'))

    def test_concurrent_replays_create_one_record(self):
        with ThreadPoolExecutor(max_workers=6) as workers:
            values = list(workers.map(lambda _: self.create(), range(6)))
        self.assertTrue(all(value == values[0] for value in values))
        self.assertEqual(1, len(self.repo.list('asset-a')))

    def test_another_review_does_not_change_first(self):
        first = self.create()
        prior = files(self.root)
        second = self.create(key='engineering-request-006', scope='后续样例范围')
        self.assertNotEqual(first['id'], second['id'])
        after = files(self.root)
        self.assertTrue(all(after.get(name) == digest for name, digest in prior.items()))
        self.assertEqual(first, self.repo.detail(first['id']))

    def test_saved_record_tampering_is_rejected(self):
        review = self.create()
        entry = (self.store.workspace, 'engineering-request-001')
        fingerprint, record = self.store.commands[entry]
        record['scope'] = '篡改的范围'
        with self.assertRaises(StoreError):
            self.repo.detail(review['id'])

    def test_derived_gap_cannot_be_removed_by_recalculating_digest(self):
        review = self.create(materials=[], basis=[])
        entry = (self.store.workspace, 'engineering-request-001')
        fingerprint, record = self.store.commands[entry]
        record['system_gaps'] = []
        record['integrity_sha256'] = mr._digest({k: v for k, v in record.items() if k != 'integrity_sha256'})
        with self.assertRaises(StoreError):
            self.repo.detail(review['id'])

    def test_routes_refuse_stopping_or_unknown_query_without_writing(self):
        server = SimpleNamespace(store=self.store, root=self.root, stopping=True,
                                 execution_admission_lock=threading.RLock())
        handler = SimpleNamespace(server=server, command='POST',
                                  read_body=Mock(return_value=self.payload()), send_json=Mock())
        self.assert_rejected_without_changes(lambda: mr.material_review_routes(
            handler, '/api/material-reviews', {}, 'engineering-route-001'))
        self.assertEqual([], self.repo.list())
        handler.send_json.assert_not_called()
        handler.command = 'GET'
        self.assert_rejected_without_changes(lambda: mr.material_review_routes(
            handler, '/api/material-reviews', {'unknown': ['x']}, None))
        handler.send_json.assert_not_called()


def main():
    started = datetime.now(timezone.utc)
    module = working_path(ROOT, 'product_console/material_reviews.py')
    before = sha256(module.read_bytes()).hexdigest()
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromTestCase(MaterialReviewChecks))
    after = sha256(module.read_bytes()).hexdigest()
    finished = datetime.now(timezone.utc)
    folder = ROOT / 'runtime/d19/checks' / (started.strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    log = stream.getvalue().encode('utf-8')
    with (folder / 'unittest.log').open('xb') as output:
        output.write(log)
    value = {'schema': 'd19-offline-material-review-checks/v1',
        'passed': result.wasSuccessful() and before == after,
        'started_at': started.isoformat(), 'finished_at': finished.isoformat(),
        'machine_seconds': (finished - started).total_seconds(), 'tests_run': result.testsRun,
        'failures': len(result.failures), 'errors': len(result.errors), 'skipped': len(result.skipped),
        'source_sha256': sha256(Path(__file__).read_bytes()).hexdigest(),
        'product_sha256_before': before, 'product_sha256_after': after,
        'log_sha256': sha256(log).hexdigest(), 'live_database_verified': False,
        'target_executions': 0, 'dependency_installs': 0, 'network_requests': 0,
        'scope': 'Disposable engineering fixtures and a fake store; no real asset evidence or target action.'}
    with (folder / 'result.json').open('x', encoding='utf-8') as output:
        json.dump(value, output, ensure_ascii=False, indent=2, sort_keys=True)
        output.write('\n')
    sys.stdout.write(stream.getvalue())
    print(json.dumps({'passed': value['passed'], 'tests_run': value['tests_run'],
                      'result': str(folder / 'result.json')}, ensure_ascii=False))
    return 0 if value['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
