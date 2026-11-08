"""D126准确派发责任工程例：只用内存替身与本轮临时字节，不启动服务或分析。"""
from copy import deepcopy
from pathlib import Path
import json
import sys
import unittest
import uuid
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'): sys.path.insert(0, str(ROOT / part))
from verification.d126 import platform as p


class Manager:
    def __init__(self, request, state):
        self.request, self.state, self.threads = request, state, {}
        self.released = False
        self.index_error = False

    def indexed(self, task_id, *, allow_missing=False):
        if self.index_error: raise ConnectionError('read-only index unavailable')
        return self.request

    def detail(self, task_id): return deepcopy(self.state)


class Client:
    def __init__(self, owner): self.owner, self.calls, self.before_post = owner, [], None
    def call(self, path, body=None, *, key=None):
        self.calls.append({'path': path, 'body': body, 'key': key})
        if self.before_post: self.before_post()
        if path.endswith('/stop'):
            return {'stop_requested': True, 'exit_confirmed': False}
        if self.owner.response_lost: raise ConnectionResetError('committed response lost')
        return {'id': self.owner.response_id}


class DispatchOwnership(unittest.TestCase):
    def setUp(self):
        self.out = p.HOME / 'unit-inputs' / ('ownership-' + uuid.uuid4().hex)
        self.out.mkdir(parents=True); self.project = self.out / 'project'; self.project.mkdir()
        self.key = 'd126-fixed-engineering-key'
        self.tid = p.owned_task_id(p.REAL_WORKSPACE, self.key)
        self.directory = self.out / 'task-originals'
        self.spec = {'engine_revision': 'e0008-i3', 'composition_sha256': 'a' * 64,
            'selected_rules': ['native.path'], 'inputs': [{'path': 'sample.py', 'sha256': 'd' * 64, 'bytes': 5}]}
        self.body = {'snapshot_id': 'snapshot-one', 'expected_plan_sha256': 'b' * 64,
            'expected_selection_sha256': 'c' * 64, 'engine_revision': 'e0008-i3',
            'expected_composition_sha256': 'a' * 64, 'selected_rules': ['native.path']}
        self.request = {'schema': 'security-native-task-request/v1', 'id': self.tid, 'workspace': p.REAL_WORKSPACE,
            'snapshot': {'id': 'snapshot-one'}, 'plan_sha256': 'b' * 64,
            'selection_sha256': 'c' * 64, 'specification': deepcopy(self.spec)}
        self.state = {'id': self.tid, 'workspace': p.REAL_WORKSPACE, 'index_state': 'committed',
            'status': 'completed', 'observed_status': 'completed', 'exit_confirmed': True,
            'cleanup_state': 'released_evidence_retained'}
        self.manager = Manager(self.request, self.state)
        self.response_lost = False; self.response_id = self.tid
        self.client = Client(self); self.ownership = {}
        self.folder_patch = patch.object(p.task_records, 'folder', return_value=self.directory)
        self.release_patch = patch.object(p.task_records, 'released', side_effect=lambda *a: self.manager.released)
        self.folder_patch.start(); self.release_patch.start()
        self.addCleanup(self.folder_patch.stop); self.addCleanup(self.release_patch.stop)

    def dispatch(self):
        return p.dispatch_owned(self.client, self.manager, self.out, self.project, self.body, self.key,
            self.spec, {'composition_sha256': 'a' * 64}, self.ownership, set())

    def close(self, *, drained=True):
        return p.close_owned_tasks(self.manager, self.client, self.ownership, admissions_drained=drained)

    def test_precise_uuid5_matches_native_producer(self):
        expected = 'st-' + uuid.uuid5(uuid.NAMESPACE_URL, p.REAL_WORKSPACE + ':native:' + self.key).hex
        self.assertEqual(self.tid, expected)
        self.assertNotEqual(self.tid, p.owned_task_id('other-workspace', self.key))

    def test_task_metering_and_responsibility_exist_before_POST(self):
        def before():
            marker = json.loads((self.out / ('dispatched-task-' + self.tid + '.json')).read_bytes())
            self.assertEqual(marker['task_id'], self.tid)
            self.assertTrue(marker['admission_intent_before_POST'])
            self.assertTrue(marker['not_execution_confirmation'])
            self.assertIn(self.tid, self.ownership)
            self.assertTrue((self.project / 'admission-intent.json').is_file())
        self.client.before_post = before
        self.assertEqual(self.dispatch()['id'], self.tid)
        self.assertEqual(len(self.client.calls), 1)

    def test_lost_response_reads_committed_exact_ID_without_rePOST(self):
        self.response_lost = True
        self.assertEqual(self.dispatch()['id'], self.tid)
        self.assertEqual(len(self.client.calls), 1)
        proof = json.loads((self.project / 'admission-readback.json').read_bytes())
        self.assertTrue(proof['response_lost']); self.assertEqual(proof['additional_POSTs'], 0)
        self.assertTrue((self.project / 'dispatch-response-failure.json').is_file())

    def test_absent_ID_is_not_execution_confirmation(self):
        self.response_lost = True; self.manager.request = None
        with self.assertRaises(p.OwnedDispatchUncertain): self.dispatch()
        proof = self.ownership[self.tid]['probe']
        self.assertEqual(proof['state'], 'not_registered_no_material')
        self.assertFalse(proof['released'])
        self.assertEqual(len(self.client.calls), 1)

    def test_absent_ID_only_releases_after_admission_requests_drained(self):
        self.response_lost = True; self.manager.request = None
        with self.assertRaises(p.OwnedDispatchUncertain): self.dispatch()
        self.assertFalse(self.close(drained=False)['native_resources_released'])
        proof = self.close(drained=True)
        self.assertTrue(proof['native_resources_released']); self.assertEqual(proof['dispatched_task_count'], 0)

    def test_uncommitted_material_preserves_unknown_responsibility(self):
        self.response_lost = True; self.manager.request = None; self.directory.mkdir()
        with self.assertRaises(p.OwnedDispatchUncertain): self.dispatch()
        proof = self.close()
        self.assertEqual(proof['owned_admission_proofs'][0]['state'], 'not_committed_material_retained')
        self.assertFalse(proof['native_resources_released']); self.assertEqual(len(self.client.calls), 1)

    def test_unreadable_index_never_becomes_absence(self):
        self.response_lost = True; self.manager.index_error = True
        with self.assertRaises(p.OwnedDispatchUncertain): self.dispatch()
        proof = self.close()
        self.assertEqual(proof['owned_admission_proofs'][0]['state'], 'unknown')
        self.assertFalse(proof['native_resources_released'])

    def test_foreign_response_ID_not_followed_or_retried(self):
        self.response_id = 'st-' + 'f' * 32
        with self.assertRaises(p.OwnedDispatchUncertain): self.dispatch()
        self.assertEqual(list(self.ownership), [self.tid]); self.assertEqual(len(self.client.calls), 1)

    def test_changed_source_specification_not_accepted_as_readback(self):
        self.request['specification']['inputs'][0]['sha256'] = 'e' * 64
        with self.assertRaises(p.OwnedDispatchUncertain): self.dispatch()
        self.assertEqual(self.ownership[self.tid]['probe']['state'], 'committed_binding_unknown')
        self.assertFalse(self.close()['native_resources_released'])

    def test_changed_selection_not_accepted_as_readback(self):
        self.request['selection_sha256'] = 'e' * 64
        with self.assertRaises(p.OwnedDispatchUncertain): self.dispatch()
        self.assertFalse(self.close()['native_resources_released'])

    def test_terminal_label_without_receipt_not_released(self):
        self.dispatch()
        proof = self.close()
        self.assertFalse(proof['native_resources_released']); self.assertEqual(proof['dispatched_task_count'], 1)
        self.assertEqual(len(self.client.calls), 1)

    def test_final_exact_receipt_allows_release(self):
        self.dispatch(); self.manager.released = True
        proof = self.close()
        self.assertTrue(proof['native_resources_released']); self.assertTrue(proof['native_threads_exited'])

    def test_ACK_is_not_worker_exit_or_resource_release(self):
        self.manager.state['status'] = 'running'; self.dispatch()
        class Worker:
            def join(self, timeout): pass
            def is_alive(self): return True
        self.manager.threads[self.tid] = Worker()
        proof = self.close()
        self.assertFalse(proof['native_threads_exited']); self.assertFalse(proof['native_resources_released'])
        self.assertEqual(self.client.calls[-1]['path'], '/tasks/' + self.tid + '/stop')
        self.assertEqual(sum(row['path'] == '/tasks' for row in self.client.calls), 1)

    def test_duplicate_local_intent_refused_before_second_POST(self):
        self.dispatch()
        with self.assertRaises(ValueError): self.dispatch()
        self.assertEqual(len(self.client.calls), 1)


if __name__ == '__main__': unittest.main(verbosity=2)
