"""Read-only gate doubles: no PostgreSQL/network/process execution."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

import d4_management_quiescence as q


class Rows:
    def __init__(self, values=()): self.values = list(values)
    def fetchone(self): return self.values[0]
    def fetchall(self): return list(self.values)
    def __iter__(self): return iter(self.values)


class Database:
    def __init__(self, *, active=0, idle=0, prepared=0, unexpected=0):
        self.active, self.idle, self.prepared, self.unexpected = active, idle, prepared, unexpected
        self.public_history = '{"name":"0005_d4_resolution.sql","sha256":"original"}'
        self.calls = []
    def __enter__(self): return self
    def __exit__(self, *_): pass
    def execute(self, sql, parameters=()):
        self.calls.append((sql, parameters))
        assert sql.lstrip().startswith(('SELECT', 'SET TRANSACTION', 'SET LOCAL')), sql
        if sql.startswith('SET') or 'pg_stat_clear_snapshot' in sql: return Rows()
        if 'current_database()' in sql:
            return Rows([{'db': 'quality_d4_rc2', 'role': 'd4_admin', 'port': 15442, 'read_only': 'on'}])
        if 'FROM pg_roles' in sql: return Rows([{'rolname': role} for role in q.ROLES])
        if 'active_other_roles' in sql: return Rows([{'active_other_roles': self.unexpected}])
        if 'FROM pg_stat_activity' in sql:
            return Rows([{'active': self.active, 'idle_in_transaction': self.idle,
                          'open_transactions': max(self.active, self.idle)}])
        if 'FROM pg_prepared_xacts' in sql: return Rows([{'prepared': self.prepared}])
        if 'FROM pg_tables' in sql: return Rows([{'tablename': name} for name in (*q.TABLES, 'schema_migrations')])
        if 'FROM public.d4_migration_history' in sql:
            return Rows([{'row_json': self.public_history}])
        if 'to_jsonb(t)::text' in sql:
            return Rows([{'row_json': '{"token":"fixture-secret-never-exported","id":1}'}])
        raise AssertionError(sql)


class QuiescenceTests(unittest.TestCase):
    def gate(self, root, **kwargs):
        events = root / 'events'; events.mkdir(exist_ok=True)
        return q.ManagementQuiescence(root, 'old-managers', events, **kwargs)

    def test_row_multiset_digest_preserves_duplicates_and_never_exports_rows(self):
        first = q.multiset_digest(['{"token":"private-a"}', '{"id":2}'])
        self.assertEqual(first, q.multiset_digest(['{"id":2}', '{"token":"private-a"}']))
        self.assertNotEqual(first, q.multiset_digest(['{"id":2}', '{"token":"private-a"}', '{"id":2}']))
        self.assertNotIn('private-a', json.dumps(first))
        self.assertEqual(set(first), {'count', 'sha256'})

    def test_database_matches_actual_roles_database_and_excludes_own_backend(self):
        with TemporaryDirectory() as temp:
            root = Path(temp); db = Database()
            with patch.object(q, 'ROOT', root):
                gate = self.gate(root, connector=lambda **_: db)
                gate.credentials = lambda: {'password': 'fixture-only'}
                gate.deadline = time.monotonic() + 15
                result = gate.database()
            self.assertEqual(len(result['business_tables']), 22)
            self.assertEqual(result['actual_catalog_table_count'], 23)
            self.assertNotIn('fixture-secret', json.dumps(result))
            activities = [(sql, args) for sql, args in db.calls if 'FROM pg_stat_activity' in sql]
            self.assertTrue(activities)
            for sql, args in activities:
                self.assertIn('pid<>pg_backend_pid()', sql)
                self.assertNotIn('LIKE', sql.upper())
                self.assertEqual(args, ('quality_d4_rc2', ['d2_control', 'd4_admin']))
            self.assertTrue(db.calls[0][0].endswith('READ ONLY'))

    def test_active_idle_in_transaction_prepared_and_other_role_xacts_all_block(self):
        for field in ('active', 'idle', 'prepared', 'unexpected'):
            with self.subTest(field=field), TemporaryDirectory() as temp:
                root = Path(temp); db = Database(**{field: 1})
                with patch.object(q, 'ROOT', root):
                    gate = self.gate(root, connector=lambda **_: db)
                    gate.credentials = lambda: {'password': 'fixture-only'}; gate.deadline = time.monotonic() + 15
                    with self.assertRaises(q.QuiescenceError) as error: gate.database()
                    self.assertEqual(error.exception.code, 'QUIESCENCE_DATABASE_TRANSACTION_ACTIVE')

    def files(self, root):
        gate = self.gate(root)
        for path in gate.protected_roots(): path.mkdir(parents=True, exist_ok=True)
        proof = root / 'management-recovery/rc3-v1/proof.json'
        proof.write_text('{"schema":"controlled-complete-fixture"}')
        return gate, proof

    def test_truncated_or_duplicate_nonfinite_json_is_not_a_complete_journal(self):
        for raw in (b'{"journal":', b'{"a":1,"a":2}', b'{"value":NaN}'):
            with self.subTest(raw=raw), self.assertRaises(q.QuiescenceError): q.strict_json(raw)

    def test_partial_paths_are_rejected_without_removing_them(self):
        for name in ('receipt.json.tmp', '.pending', 'proof.partial.json'):
            with self.subTest(name=name), TemporaryDirectory() as temp:
                root = Path(temp)
                with patch.object(q, 'ROOT', root):
                    gate, proof = self.files(root)
                    partial = proof.with_name(name); partial.write_bytes(b'{')
                    gate.deadline = time.monotonic() + 15
                    with self.assertRaises(q.QuiescenceError): gate.filesystem()
                    self.assertEqual(partial.read_bytes(), b'{')

    def test_nonempty_staging_blocks_even_a_complete_json_file(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            with patch.object(q, 'ROOT', root):
                gate, _ = self.files(root)
                path = root / 'store/rc2/staging/orphan.json'; path.write_text('{}')
                gate.deadline = time.monotonic() + 15
                with self.assertRaises(q.QuiescenceError) as error: gate.filesystem()
                self.assertEqual(error.exception.code, 'QUIESCENCE_UNCOMMITTED_EVIDENCE_STAGING')
                self.assertTrue(path.exists())

    def test_retiring_intents_are_preserved_and_not_orphan_tmp_paths(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            with patch.object(q, 'ROOT', root):
                gate, _ = self.files(root)
                handles = root / 'service-handles'; handles.mkdir()
                marker = handles / 'recovery-control.retiring.json'; marker.write_text('{"intent":"known"}')
                gate.deadline = time.monotonic() + 15
                gate.filesystem()
                self.assertEqual(marker.read_text(), '{"intent":"known"}')
                self.assertFalse(q.TEMP_NAME.search(marker.name))

    def test_post_gate_rejects_changed_valid_json_and_persists_failure_without_cleanup(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            with patch.object(q, 'ROOT', root):
                gate, proof = self.files(root)
                gate.database = lambda: {'business_tables': {name: {'count': 0, 'sha256': '0'*64} for name in q.TABLES}}
                before = gate.observe('preflight')
                proof.write_text('{"changed":true}')
                with self.assertRaises(q.QuiescenceError) as error: gate.observe('post-control', before)
                self.assertEqual(error.exception.code, 'QUIESCENCE_FACT_CHANGED_SINCE_PREFLIGHT')
                failed = json.loads((gate.events / 'quiescence-post-control-failed.json').read_bytes())
                self.assertFalse(failed['passed']); self.assertTrue(failed['responsibility_retained'])
                self.assertFalse(failed['graceful_application_exit_proven'])
                self.assertTrue(proof.exists())

    def test_different_table_sha_between_two_read_only_snapshots_blocks_observation(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            with patch.object(q, 'ROOT', root):
                gate, _ = self.files(root)
                with patch.object(gate, 'database', side_effect=[{'fact': 1}, {'fact': 2}]), self.assertRaises(q.QuiescenceError) as error:
                    gate.observe('preflight')
                self.assertEqual(error.exception.code, 'QUIESCENCE_FACT_CHANGED_DURING_OBSERVATION')

    def test_public_migration_history_change_blocks_post_gate(self):
        with TemporaryDirectory() as temp:
            root = Path(temp); db = Database()
            with patch.object(q, 'ROOT', root):
                gate, _ = self.files(root)
                gate.connector = lambda **_: db
                gate.credentials = lambda: {'password': 'fixture-only'}
                before = gate.observe('preflight')
                self.assertEqual(before['database']['actual_migration_history']['count'], 1)
                db.public_history = '{"name":"0005_d4_resolution.sql","sha256":"changed"}'
                with self.assertRaises(q.QuiescenceError) as error: gate.observe('post-control', before)
                self.assertEqual(error.exception.code, 'QUIESCENCE_FACT_CHANGED_SINCE_PREFLIGHT')
                failed = json.loads((gate.events / 'quiescence-post-control-failed.json').read_bytes())
                self.assertTrue(failed['responsibility_retained']); self.assertFalse(failed['passed'])


if __name__ == '__main__':
    unittest.main()
