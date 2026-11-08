# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Pure checks for the exact real gpg-v1 pending pair, no service/VM actions."""
from contextlib import redirect_stdout
from copy import deepcopy
import io,json
from pathlib import Path
from types import SimpleNamespace
import sys,unittest
from unittest.mock import patch
from . import retire_pending as retire


class PendingRetirementTests(unittest.TestCase):
    def test_default_is_zero_task_io_and_missing_publication_blocks_before_io(self):
        with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),redirect_stdout(io.StringIO()) as out:
            self.assertEqual(retire.main([]),0)
        self.assertEqual(json.loads(out.getvalue())['shutdown_requests'],0)
        with (patch.object(retire,'AUDIT_SHA',None),patch.object(Path,'exists',side_effect=AssertionError('IO')),
                self.assertRaisesRegex(ValueError,'SHA bindings')):
            retire.execute()

    def test_real_original_start_bindings_are_copied_exactly(self):
        root=Path(__file__).resolve().parents[3]
        value=json.loads((root/'runtime/d4/normal-sequence/rc7-gpg-v1-foundation-20261024T112948Z-fe708e16/start-pending-result.json').read_bytes())
        self.assertTrue(value['successful']);self.assertTrue(value['cleanup_confirmed'])
        self.assertEqual(len(retire.SERVICES),2)
        for actual,expected in zip(retire.SERVICES,value['service_bindings']):
            for key in ('role','port','process','handle','settings_sha256','started_sha256'):self.assertEqual(actual[key],expected[key])
            for key in ('settings','events'):self.assertEqual(actual[key],Path(expected[key]))
        retire.validate_bindings()

    def test_same_frozen_platform_and_real_completed_ready_publication_required(self):
        self.assertEqual(retire.SOURCE,retire.MANAGEMENT)
        value={'phase':'publish-ready','successful':True,'binding':{'platform_version':'0.4.0rc7','baseline_sha256':retire.SOURCE,'platform_files':46},
            'cleanup':{'confirmed':True},'services_started':False,'project_executions':0,'metadata':{'original_settings_changed':False,
                'publication':[{'target':str(retire.ROOT/p)} for p in ('control-secrets/rc7-gpg-v1/settings.ready-v1.json',
                    'supervisor-secrets/rc7-gpg-v1/inventree/settings.ready-v1.json','supervisor-secrets/rc7-gpg-v1/paperless/settings.ready-v1.json')]}}
        retire.validate_audit(value)
        for field,wrong in (('successful',False),('project_executions',1)):
            changed=deepcopy(value);changed[field]=wrong
            with self.subTest(field=field),self.assertRaises(ValueError):retire.validate_audit(changed)

    def test_only_original_two_mtls_listeners_no_temporary_manager_ports(self):
        for port in (18555,18556,18557,18558,443):
            with patch.object(retire.ssl,'create_default_context',side_effect=AssertionError('TLS')),self.assertRaises(ValueError):
                retire.shutdown_once({'url':'https://127.0.0.1:'+str(port)},port,float('inf'))

    def test_real_database_gate_selects_only_new_gpg_database_and_requires_zero_business(self):
        tables=('entities','entity_links','meta','principals','target_locks','runs','accounts','reservations','operations','actions','events','commands','outbox','receipts','observation_index','intakes','d3_progress','d3_cancellations','d4_projects','d4_actions','d4_unknowns','d4_resolutions')
        calls=[]
        class Query:
            def __init__(self,rows):self.rows=rows
            def __iter__(self):return iter(self.rows)
            def fetchone(self):return self.rows[0]
            def fetchall(self):return self.rows
        class Connection:
            def __enter__(self):return self
            def __exit__(self,*args):return False
            def execute(self,sql,args=()):
                calls.append(sql)
                if sql.startswith('SET ') or 'pg_stat_clear_snapshot' in sql:return Query([])
                if 'current_database()' in sql:return Query([{'db':'quality_d4_rc7_gpg_v1','role':'d4_admin','read_only':'on','isolation':'repeatable read','port':15442}])
                if 'FROM pg_roles' in sql:return Query([{'rolname':'d2_control'},{'rolname':'d4_admin'}])
                if 'FROM pg_stat_activity' in sql:return Query([{'active':0,'idle_in_transaction':0,'open_transactions':0}])
                if 'pg_prepared_xacts' in sql:return Query([{'prepared':0}])
                if 'pg_tables' in sql:return Query([{'tablename':t} for t in (*tables,'schema_migrations')])
                if sql.startswith('SELECT to_jsonb'):return Query([])
                if 'AS nonterminal_runs' in sql:return Query([{'nonterminal_runs':0,'target_locks':0,'unsettled_reservations':0,'unresolved_unknowns':0}])
                if "kind IN ('Run'" in sql:return Query([{'n':0}])
                raise AssertionError(sql)
        credentials={'host':'127.0.0.1','port':15442,'dbname':'quality_d4_rc7_gpg_v1','user':'d4_admin','password':'synthetic-test-only'}
        q=SimpleNamespace(TABLES=tables,checked=lambda p:SimpleNamespace(read_bytes=lambda:json.dumps(credentials).encode()),strict_json=json.loads,
            multiset_digest=lambda rows:{'count':len(list(rows)),'sha256':'synthetic-test-empty'})
        gate=retire.NormalGate(Path('test-events'),q);gate.deadline=float('inf')
        with patch.dict(sys.modules,{'psycopg':SimpleNamespace(connect=lambda **kwargs:Connection()),'psycopg.rows':SimpleNamespace(dict_row=None)}):
            result=gate.database()
        self.assertEqual(result['business_runs'],0);self.assertIn('READ ONLY',calls[0])
        self.assertTrue(all(sql.split()[0] in {'SET','SELECT'} for sql in calls))
        self.assertTrue(any("datname='quality_d4_rc7_gpg_v1'" in sql for sql in calls))


if __name__=='__main__':unittest.main(verbosity=2)
