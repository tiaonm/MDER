"""外部资料契约的普通工程用例；内存仓库不是独立真值或生产准入证明。"""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
import base64
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'src'))
from verification.d113 import test_ai_review as controls
from product_console.security import contracts as c
from product_console.security.ai import rule_datasets as module
from product_console.store import StoreError


class ScopedRepo(controls.MemoryRepo):
    """仅替代持久层，保留当前工作区闭包和原件深拷贝语义。"""
    def __init__(self, store, rows=None):
        super().__init__(); self.store = store
        if rows is not None:self.rows = rows

    def get(self, kind, identity, db=None):
        row = super().get(kind, identity, db)
        if row['workspace'] != self.store.workspace:
            c.fail('RULE_DATASET_NOT_FOUND', '工程资料不属于当前工作区', 404)
        return row

    def list(self, kind, subject=None, db=None):
        return [r for r in super().list(kind, subject, db) if r['workspace'] == self.store.workspace]


def payload(raw=b'def normal():\n    return "fixed data"\n'):
    """良性字节只用于文件/行预期契约，本组不执行或导入其中模块。"""
    return {'name': 'external reference engineering control', 'recipe_sha256': 'a' * 64,
        'files': [{'id': 'file-1', 'path': 'module.py', 'content_base64': base64.b64encode(raw).decode(),
            'sha256': c.digest(raw), 'origin': {'url': 'https://raw.githubusercontent.com/example/reference/' + 'b' * 40 + '/module.py',
                'revision': 'b' * 40, 'license': 'MIT (declared, not verified)'}}],
        'cases': [{'id': 'normal-1', 'file_id': 'file-1', 'start_line': 1, 'end_line': len(raw.splitlines()),
            'expected': 'no_candidate', 'oracle': {'kind': 'operator_review_required',
                'reference': 'line range requires review', 'note': '工程预期；来源并未被平台独立证明。'}}]}


class Datasets(unittest.TestCase):
    def setUp(self):
        self.store = controls.MemoryStore()
        self.broker = type('Broker', (), {'store': self.store})()
        self.service = module.Datasets(self.broker); self.repo = ScopedRepo(self.store); self.service.repo = self.repo
        self.counter = 0

    def key(self):
        self.counter += 1; return 'dataset-control-' + str(self.counter)

    def register(self, body=None, key=None):
        return self.service.register(payload() if body is None else body, key or self.key())

    def review(self, row, **changes):
        body = {'expected_previous_id': row['id'], 'status': 'approved',
            'note': '工程身份声明用于普通契约验证，不构成独立人工真值或实际发布批准。',
            'confirm_origin': True, 'confirm_oracle': True, 'confirm_separation': True, **changes}
        return self.service.review(row['dataset_id'], body, self.key())

    def rejects(self, fn, code=None):
        with self.assertRaises(StoreError) as caught:fn()
        if code:self.assertEqual(caught.exception.code, 'SECURITY_' + code)

    def rehash(self, row_id, **changes):
        row = next(r['value'] for r in self.repo.rows if r['value']['id'] == row_id)
        row.update(changes); row['sha256'] = c.digest(c.encoded({k: v for k, v in row.items() if k != 'sha256'}))
        return row

    def test_register_is_pending_not_independent_approval(self):
        row = self.register()
        self.assertEqual(row['status'], 'pending'); self.assertEqual(row['external_provenance'], 'operator_declared_not_verified')
        self.assertEqual(row['external_independence'], 'not_attested'); self.assertFalse(row['all_oracles_upstream'])

    def test_get_returns_exact_original_bytes(self):
        original = self.register(); self.assertEqual(self.service.get(original['id']), original)
        self.assertEqual(base64.b64decode(original['files'][0]['content_base64']), b'def normal():\n    return "fixed data"\n')

    def test_history_omits_base64_but_keeps_original_digest(self):
        row = self.register(); item = self.service.history()['items'][0]
        self.assertNotIn('content_base64', item['files'][0]); self.assertTrue(item['content_omitted'])
        self.assertEqual(item['sha256'], row['sha256']); self.assertEqual(self.service.get(row['id']), row)

    def test_missing_schema_read_does_not_register_or_prepare(self):
        with patch.object(self.repo, 'ready', return_value=False):
            view = self.service.history()
        self.assertFalse(view['schema_ready']); self.assertEqual(view['history'], []); self.assertEqual(self.repo.rows, [])

    def test_unknown_top_level_truth_flag_rejected(self):
        body = payload(); body['independent_external'] = True
        self.rejects(lambda:self.register(body), 'FIELDS')

    def test_unknown_file_fields_rejected(self):
        body = payload(); body['files'][0]['expected'] = 'confirmed'
        self.rejects(lambda:self.register(body), 'FIELDS')

    def test_traversal_and_absolute_paths_rejected(self):
        for path in ['../module.py', 'C:/module.py', '/module.py', 'a\\module.py']:
            body = payload(); body['files'][0]['path'] = path
            self.rejects(lambda:self.register(body))

    def test_non_python_suffix_rejected(self):
        body = payload(); body['files'][0]['path'] = 'module.js'
        self.rejects(lambda:self.register(body), 'RULE_DATASET_LANGUAGE')

    def test_file_digest_cannot_be_forged(self):
        body = payload(); body['files'][0]['sha256'] = '0' * 64
        self.rejects(lambda:self.register(body), 'RULE_DATASET_FILE_DIGEST')

    def test_invalid_base64_rejected(self):
        body = payload(); body['files'][0]['content_base64'] = '!notbase64!'
        self.rejects(lambda:self.register(body), 'RULE_DATASET_BASE64')

    def test_utf8_bom_and_crlf_preserved(self):
        raw = b'\xef\xbb\xbf# coding: utf-8\r\ndef normal():\r\n    return 1\r\n'
        row = self.register(payload(raw)); self.assertEqual(base64.b64decode(row['files'][0]['content_base64']), raw)

    def test_other_encoding_declaration_rejected(self):
        self.rejects(lambda:self.register(payload(b'# coding: latin-1\nvalue = "plain"\n')), 'RULE_DATASET_ENCODING')

    def test_development_project_urls_rejected(self):
        for repo in ['PyGoat', 'NodeGoat', 'goof', 'nodejs-goof']:
            body = payload(); body['files'][0]['origin']['url'] = 'https://raw.githubusercontent.com/org/' + repo + '/' + 'b'*40 + '/module.py'
            self.rejects(lambda:self.register(body), 'RULE_DATASET_CONTAMINATION')

    def test_origin_requires_fixed_revision_and_no_secrets(self):
        for url in ['http://example.com/'+'b'*40+'/module.py', 'https://user:secret@example.com/'+'b'*40+'/module.py',
            'https://example.com/main/module.py', 'https://example.com/'+'b'*40+'/module.py?token=secret']:
            body = payload(); body['files'][0]['origin']['url'] = url
            self.rejects(lambda:self.register(body))

    def test_duplicate_file_id_and_path_rejected(self):
        body = payload(); body['files'].append(deepcopy(body['files'][0]))
        self.rejects(lambda:self.register(body), 'RULE_DATASET_DUPLICATE')

    def test_case_file_reference_and_expected_types_closed(self):
        for changes in [{'file_id': 'missing'}, {'expected': ['candidate']}, {'expected': 'confirmed'}]:
            body = payload(); body['cases'][0].update(changes)
            self.rejects(lambda:self.register(body))

    def test_boolean_or_out_of_source_line_range_rejected(self):
        for changes in [{'start_line': True}, {'start_line': 0}, {'end_line': 3}, {'start_line': 2, 'end_line': 1}]:
            body = payload(); body['cases'][0].update(changes)
            self.rejects(lambda:self.register(body), 'RULE_DATASET_RANGE')

    def test_overlapping_cases_not_double_counted(self):
        body = payload(); second = deepcopy(body['cases'][0]); second['id'] = 'same-lines'; body['cases'].append(second)
        self.rejects(lambda:self.register(body), 'RULE_DATASET_OVERLAP')

    def test_adjacent_ranges_allowed(self):
        body = payload(); body['cases'][0]['end_line'] = 1
        second = deepcopy(body['cases'][0]); second.update(id='line-2', start_line=2, end_line=2); body['cases'].append(second)
        self.assertEqual(len(self.register(body)['cases']), 2)

    def test_unrecognized_oracle_kind_rejected(self):
        body = payload(); body['cases'][0]['oracle']['kind'] = 'ai_confirmed_truth'
        self.rejects(lambda:self.register(body), 'RULE_DATASET_ORACLE')

    def test_unknown_oracle_remains_reference_even_after_attestation(self):
        row = self.review(self.register())
        self.assertFalse(row['all_oracles_upstream']); self.assertEqual(row['cases'][0]['oracle']['kind'], 'operator_review_required')
        self.assertEqual(self.service.approved(row['id']), row)

    def test_upstream_annotation_does_not_auto_approve(self):
        body = payload(); body['cases'][0]['oracle']['kind'] = 'upstream_annotation'
        row = self.register(body); self.assertTrue(row['all_oracles_upstream'])
        self.rejects(lambda:self.service.approved(row['id']), 'RULE_DATASET_INACTIVE')

    def test_all_confirmations_must_be_true_to_approve(self):
        row = self.register()
        for name in ['confirm_origin', 'confirm_oracle', 'confirm_separation']:
            self.rejects(lambda:self.review(row, **{name:False}), 'RULE_DATASET_CONFIRM')
        self.assertEqual(len(self.repo.rows), 1)

    def test_actor_and_review_source_not_request_spoofed(self):
        row = self.register()
        self.rejects(lambda:self.review(row, review_actor='someone-else'), 'FIELDS')
        approved = self.review(row); self.assertEqual(approved['review_actor'], self.store.actor)
        self.assertEqual(approved['review_origin'], module.REVIEW_ORIGIN)

    def test_delegated_review_not_independent_operator(self):
        row = self.review(self.register(), origin='delegated_source_review')
        self.assertEqual(row['review_origin'], module.DELEGATED_ORIGIN)
        self.assertEqual(row['external_independence'], module.DELEGATED_ORIGIN)
        self.assertNotEqual(row['external_independence'], 'operator_attested')
        self.assertEqual(self.service.evaluate_input(row['id']), row)

    def test_unknown_review_origin_rejected(self):
        row = self.register()
        for origin in [None, True, [], 'independent_human']:
            self.rejects(lambda:self.review(row, origin=origin), 'RULE_DATASET_REVIEW_ORIGIN')

    def test_malformed_review_input_is_controlled(self):
        row = self.register()
        for body in [None, [], 'approved']:
            self.rejects(lambda:self.service.review(row['dataset_id'], body, self.key()), 'FIELDS')
        self.rejects(lambda:self.service.review([], {}, self.key()), 'RULE_DATASET_ID')
        self.rejects(lambda:self.review(row, expected_previous_id=[]), 'RULE_DATASET_ID')

    def test_saved_unknown_field_does_not_gain_authority_by_rehashing(self):
        row = self.register(); self.rehash(row['id'], production_eligible=True)
        self.rejects(lambda:self.service.get(row['id']), 'FIELDS')

    def test_saved_malformed_files_are_controlled(self):
        row = self.register(); self.rehash(row['id'], files=None)
        self.rejects(lambda:self.service.get(row['id']), 'RULE_DATASET_RECORD')

    def test_saved_malformed_confirmations_are_controlled(self):
        row = self.review(self.register()); self.rehash(row['id'], review_confirmations=[])
        self.rejects(lambda:self.service.approved(row['id']), 'RULE_DATASET_ATTESTATION')

    def test_stale_review_cannot_replace_latest(self):
        original = self.register(); self.review(original)
        self.rejects(lambda:self.review(original, status='rejected'), 'RULE_DATASET_CONFLICT')
        self.assertEqual(len(self.repo.rows), 2)

    def test_withdrawn_dataset_not_reused_old_approval_retained(self):
        original = self.register(); approved = self.review(original); self.review(approved, status='withdrawn')
        self.rejects(lambda:self.service.approved(approved['id']), 'RULE_DATASET_INACTIVE')
        self.assertEqual(self.service.get(approved['id']), approved); self.assertEqual(len(self.service.history()['history']), 3)

    def test_approval_expiry_stops_reuse(self):
        row = self.review(self.register()); self.rehash(row['id'], expires_at=(datetime.now(timezone.utc)-timedelta(seconds=1)).isoformat())
        self.rejects(lambda:self.service.approved(row['id']), 'RULE_DATASET_INACTIVE')
        self.assertEqual(self.service.history()['items'][0]['effective_status'], 'expired')

    def test_naive_expiry_does_not_become_uncontrolled_exception(self):
        row = self.review(self.register()); self.rehash(row['id'], expires_at='2026-11-05T00:00:00')
        self.rejects(lambda:self.service.approved(row['id']), 'RULE_DATASET_EXPIRY')

    def test_embedded_content_digest_rechecked_even_with_new_outer_sha(self):
        row = self.register(); files = deepcopy(row['files']); files[0]['content_base64'] = base64.b64encode(b'changed\n').decode()
        self.rehash(row['id'], files=files)
        self.rejects(lambda:self.service.get(row['id']), 'RULE_DATASET_FILE_DIGEST')

    def test_original_payload_sha_rechecked(self):
        row = self.register(); stored = next(r['value']for r in self.repo.rows if r['value']['id']==row['id']); stored['name'] = 'changed'
        self.rejects(lambda:self.service.get(row['id']), 'RULE_DATASET_DIGEST')

    def test_idempotent_registration_does_not_add_version(self):
        body = payload(); row = self.register(body, key='same-command')
        self.assertEqual(self.register(body, key='same-command'), row); self.assertEqual(len(self.repo.rows), 1)

    def test_quota_counts_revisions_without_removing_history(self):
        row = self.register()
        with patch.object(module, 'MAX_STORED_BYTES', row['source_bytes']):
            self.rejects(lambda:self.review(row), 'RULE_DATASET_QUOTA')
        self.assertEqual(len(self.repo.rows), 1)

    def test_family_and_record_quotas_are_atomic_checks(self):
        self.register()
        with patch.object(module, 'MAX_FAMILIES', 1):self.rejects(lambda:self.register(), 'RULE_DATASET_QUOTA')
        with patch.object(module, 'MAX_RECORDS', 1):self.rejects(lambda:self.register(), 'RULE_DATASET_QUOTA')

    def test_other_workspace_cannot_read_or_approve(self):
        row = self.register(); other = controls.MemoryStore(); other.workspace = 'another-workspace'
        service = module.Datasets(type('Broker', (), {'store':other})()); service.repo = ScopedRepo(other, self.repo.rows)
        self.rejects(lambda:service.get(row['id']), 'RULE_DATASET_NOT_FOUND'); self.assertEqual(service.history()['items'], [])

    def test_database_record_digest_is_separate_guard(self):
        row = self.register(); repo = module.DatasetRepository(self.store)
        record = {'id':row['id'], 'kind':'dataset', 'payload':row, 'payload_sha256':'0'*64}
        self.rejects(lambda:repo.checked(record), 'RULE_DATASET_RECORD')


if __name__ == '__main__':unittest.main(verbosity=2)
