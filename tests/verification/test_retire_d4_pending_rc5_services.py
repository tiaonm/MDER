"""Pure pending-phase guards; no actual service, database or VM runs."""
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import ast
import importlib.machinery
import json
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
import retire_d4_pending_rc5_services as retire


class PendingTests(unittest.TestCase):
    def test_default_does_not_read_or_execute(self):
        with patch.object(retire,'execute',side_effect=AssertionError('execute')),patch.object(Path,'read_bytes',side_effect=AssertionError('read')),redirect_stdout(StringIO()) as output:
            self.assertEqual(retire.main([]),0)
        self.assertEqual(json.loads(output.getvalue())['shutdown_requests'],0)

    def test_only_pinned_pending_pair_settings_and_started_facts(self):
        self.assertEqual([(r['process']['pid'],r['process']['starttime']) for r in retire.SERVICES],[(437185,3001589),(437279,3001653)])
        self.assertTrue(all(r['settings'].name=='settings.json' and len(r['settings_sha256'])==len(r['started_sha256'])==64 for r in retire.SERVICES))
        self.assertTrue(all('normal-rc5-start-pending-20261023T073831Z-4a298cca' in str(r['events']) for r in retire.SERVICES))

    def test_preflight_requires_actual_30_complete_checks_and_same_pending_settings(self):
        value={'schema':'d4-control-preflight/v1','platform_version':'0.4.0rc5','execution_baseline_sha256':retire.SOURCE,
            'settings_sha256':retire.SERVICES[0]['settings_sha256'],'control_preflight_passed':True,'all_listed_checks_executed':True,'fatal_error':None,
            'checks':[{'name':'fixture-'+str(i),'status':'passed'} for i in range(30)]}
        retire.validate_preflight(value,value['settings_sha256'])
        for key,wrong in [('execution_baseline_sha256','0'*64),('settings_sha256','wrong'),('all_listed_checks_executed',False)]:
            other=deepcopy(value);other[key]=wrong
            with self.subTest(key=key),self.assertRaises(ValueError):retire.validate_preflight(other,value['settings_sha256'])
        value['checks'].pop()
        with self.assertRaises(ValueError):retire.validate_preflight(value,value['settings_sha256'])

    def test_ready_publication_is_required_and_uses_real_target_field(self):
        targets=['control-secrets/rc5/settings.ready-v1.json','supervisor-secrets/rc5/inventree/settings.ready-v1.json','supervisor-secrets/rc5/paperless/settings.ready-v1.json']
        value={'phase':'publish-ready','successful':True,'binding':{'platform_version':'0.4.0rc5','baseline_sha256':retire.SOURCE,'platform_files':46},
            'cleanup':{'confirmed':True},'services_started':False,'project_executions':0,'metadata':{'original_settings_changed':False,
                'publication':[{'target':str(retire.ROOT/p),'source':'explicit-fixture','sha256':'a'*64} for p in targets]}}
        retire.validate_audit(value)
        value['metadata']['publication'].pop()
        with self.assertRaises(ValueError):retire.validate_audit(value)

    def database(self, *, business=0, active=0):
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
                if sql.startswith('SET '):return Query([])
                if 'current_database()' in sql:return Query([{'db':'quality_d4_rc5','role':'d4_admin','read_only':'on','isolation':'repeatable read','port':15442}])
                if 'FROM pg_roles' in sql:return Query([{'rolname':'d2_control'},{'rolname':'d4_admin'}])
                if 'FROM pg_stat_activity' in sql:return Query([{'active':active,'idle_in_transaction':0,'open_transactions':0}])
                if 'pg_prepared_xacts' in sql:return Query([{'prepared':0}])
                if 'pg_tables' in sql:return Query([{'tablename':t} for t in (*tables,'schema_migrations')])
                if sql.startswith('SELECT to_jsonb'):return Query([])
                if 'AS nonterminal_runs' in sql:return Query([{'nonterminal_runs':0,'target_locks':0,'unsettled_reservations':0,'unresolved_unknowns':0}])
                if "kind IN ('Run'" in sql:return Query([{'n':business}])
                if 'pg_stat_clear_snapshot' in sql:return Query([])
                raise AssertionError(sql)
        credential={'host':'127.0.0.1','port':15442,'dbname':'quality_d4_rc5','user':'d4_admin','password':'explicit-private-fixture'}
        q=SimpleNamespace(TABLES=tables,checked=lambda p:SimpleNamespace(read_bytes=lambda:json.dumps(credential).encode()),strict_json=json.loads,
            multiset_digest=lambda rows:{'count':len(list(rows)),'sha256':'explicit-empty-fixture'})
        gate=retire.NormalGate(Path('fixture-events'),q);gate.deadline=float('inf')
        modules={'psycopg':SimpleNamespace(connect=lambda **kwargs:Connection()),'psycopg.rows':SimpleNamespace(dict_row=None)}
        with patch.dict(sys.modules,modules):result=gate.database()
        return result,calls

    def test_actual_database_gate_controlflow_is_readonly_and_requires_zero_business(self):
        result,calls=self.database()
        self.assertEqual(result['business_runs'],0)
        self.assertIn('READ ONLY',calls[0])
        self.assertTrue(all(sql.split()[0] in {'SET','SELECT'} for sql in calls))
        with self.assertRaisesRegex(ValueError,'business entities'):self.database(business=1)
        with self.assertRaisesRegex(ValueError,'active/open/prepared'):self.database(active=1)

    def test_temporary_or_ready_control_urls_cannot_be_selected(self):
        for port in (18555,18557,18558):
            with patch.object(retire.ssl,'create_default_context',side_effect=AssertionError('TLS')),self.assertRaises(ValueError):
                retire.shutdown_once({'url':'https://127.0.0.1:'+str(port)},port,100)

    def test_pinned_original_helper_import_closure_uses_its_actual_directories(self):
        # Resolve the guest module graph from its exact pinned paths without
        # importing lifecycle code or needing those POSIX paths on Windows.
        imports={'d4_management_quiescence','followup_d4_temporary_sigint','retire_d4_approved_supervisor','setup_d4_linux'}
        by_name={p.stem:p for p in retire.PINS}
        pending=list(imports);seen=set()
        local=Path(__file__).resolve().parent
        while pending:
            name=pending.pop()
            if name in seen:continue
            seen.add(name);self.assertIn(name,by_name)
            self.assertIn(by_name[name].parent,retire.HELPER_DIRECTORIES)
            tree=ast.parse((local/(name+'.py')).read_bytes())
            for node in tree.body:
                if isinstance(node,ast.ImportFrom) and node.module in by_name:pending.append(node.module)
                if isinstance(node,ast.Import):pending.extend(item.name for item in node.names if item.name in by_name)
        self.assertEqual(seen,set(by_name))
        self.assertIn(retire.ROOT/'operator/runtime-rc4',retire.HELPER_DIRECTORIES)
        self.assertNotIn(retire.ROOT/'operator/runtime-rc5',retire.HELPER_DIRECTORIES)


if __name__=='__main__':unittest.main()
