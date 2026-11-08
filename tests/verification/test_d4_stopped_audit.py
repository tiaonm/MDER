"""Pure negative checks for the fixed SELECT-only acceptance auditor."""
import contextlib
import base64
from copy import deepcopy
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from verification import audit_d4_stopped_resolution as audit


def fixture():
    rows={key:[] for key in ('unknowns','actions','progress','normal_receipts','legacy_actions','cancellations','events','core','reservations','accounts','resolutions','observations','index','intakes','locks')}
    rows['manifest']={'token':'secret-manifest','value':1}
    rows['unknowns']=[{'digest':audit.UNKNOWN_DIGEST,'envelope':{'token':'secret-envelope'}}]
    rows['actions']=[{'token':'secret-action','action_id':'action'}]
    rows['progress']=[{'envelope':{'token':'secret-progress'}}]
    rows['cancellations']=[{'reason':'deadline_exceeded','completion_first':False,'seq':8,'cancel_id':'cancel'}]
    for level in sorted(audit.LEVELS):
        for unit in sorted(audit.UNITS):
            row={'run_id':audit.RUN,'workspace_id':audit.WS,'scope_id':audit.SCOPE,'level':level,'account_id':level,'unit':unit,'amount':1 if unit=='start_unit' else 0,'used':1 if unit=='start_unit' else 0,'settled':False}
            rows['reservations'].append(row)
            rows['accounts'].append({key:row[key] for key in ('workspace_id','scope_id','level','account_id','unit')}|{'reserved':0,'consumed':row['used'],'ceiling':10})
    for kind,_ in audit.CORE:
        rows['core'].append({'kind':kind,'version':7,'body':{'row_version':7,'execution_state':'cancel_requested','cleanup_state':'pending'}})
        for version in range(2 if kind=='ExecutionOperation' else 1,8):
            rows['events'].append({'kind':kind,'version':version,'edge':'EX_cancel_request' if version==7 else 'prior','fact':{'cancellation_seq':8} if version==7 else {'token':'secret-event'}})
    return rows


class StoppedAuditTests(unittest.TestCase):
    def setUp(self):
        self.rows=fixture();self.before=audit.summarize(self.rows)
        self.before['manifest_digest']=audit.MANIFEST_DIGEST

    def test_default_prepare_performs_no_task_reads_imports_or_network(self):
        output=io.StringIO()
        with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),patch.object(audit.Audit,'run',side_effect=AssertionError('execute')),contextlib.redirect_stdout(output):
            self.assertEqual(audit.main([]),0)
        self.assertEqual(json.loads(output.getvalue())['task_reads'],0)

    def test_public_snapshot_contains_no_raw_database_rows_or_token_values(self):
        serialized=json.dumps(self.before)
        for secret in ('secret-manifest','secret-envelope','secret-action','secret-progress','secret-event'):
            self.assertNotIn(secret,serialized)
        self.assertNotIn('envelope',self.before);self.assertNotIn('body',self.before)

    def test_event_prefix_or_original_progress_change_is_rejected(self):
        audit.validate_prefix(self.before,self.rows)
        self.rows['events'][0]['fact']={'changed':True}
        with self.assertRaisesRegex(audit.AuditError,'EVENT_PREFIX_CHANGED'):audit.validate_prefix(self.before,self.rows)
        self.rows=fixture();self.rows['progress'][0]['envelope']['token']='other'
        with self.assertRaisesRegex(audit.AuditError,'PROGRESS_CHANGED'):audit.validate_prefix(self.before,self.rows)

    def test_all_ten_settled_preserve_original_start_consumption(self):
        for row in self.rows['reservations']:row['settled']=True
        self.assertEqual(audit.validate_ledger(self.before,self.rows)['levels'],5)
        self.rows['accounts'][0]['consumed']=0 if self.rows['accounts'][0]['consumed'] else 1
        with self.assertRaisesRegex(audit.AuditError,'CONSUMPTION_REFUNDED'):audit.validate_ledger(self.before,self.rows)

    def test_duplicate_level_cannot_pass_merely_by_ten_rows(self):
        self.rows['reservations'][-1]=deepcopy(self.rows['reservations'][0])
        for row in self.rows['reservations']:row['settled']=True
        with self.assertRaisesRegex(audit.AuditError,'TEN_RESERVATIONS_REQUIRED'):audit.validate_ledger(self.before,self.rows)

    def resolved(self):
        resolution={'seq':9,'digest':'resolution','envelope':{'body':{'observed_at':'2026-10-23T08:00:00Z'}}}
        self.rows['resolutions']=[resolution]
        for core in self.rows['core']:
            kind=core['kind'];body=core['body'];body.update(row_version=9,execution_state='cancelled',cleanup_state='cleaned');core['version']=9
            if kind=='ExecutionOperation':
                body.update(provider_state_raw={'original_status':'unknown','receipt_digest':audit.UNKNOWN_DIGEST,'management_resolution_digest':'resolution','resolution_seq':9},confirmed_ended_at='2026-10-23T08:00:00Z')
            for version,edge in ((8,'CL_done'),(9,'EX_cancel_stopped')):
                self.rows['events'].append({'kind':kind,'version':version,'edge':edge,'fact':{'cancel_seq':8,'resolution_seq':9,'resolution_digest':'resolution','receipt_digest':audit.UNKNOWN_DIGEST,'execution_outcome':'cancelled','supervisor_cancel_acknowledged':False,'initial_expected_version':7,'commit_expected_version':7,'cancel_event_versions':[]}})

    def test_cancel_sequence_cas_and_operation_mirror_are_real_separate_guards(self):
        self.resolved();result=audit.validate_core(self.rows,self.before,audit.UNKNOWN_DIGEST)
        self.assertEqual(len(result['continuous_closeout_cas']),3)
        self.rows['cancellations'][0]['seq']=10
        with self.assertRaisesRegex(audit.AuditError,'SERVICE_ORDER_INVALID'):audit.validate_core(self.rows,self.before,audit.UNKNOWN_DIGEST)

    def test_cas_gap_or_unbound_operation_mirror_cannot_pass_terminal_state_only(self):
        self.resolved();operation=next(row for row in self.rows['core'] if row['kind']=='ExecutionOperation')
        operation['body']['provider_state_raw']['management_resolution_digest']='other'
        with self.assertRaisesRegex(audit.AuditError,'OPERATION_MIRROR_FACT'):audit.validate_core(self.rows,self.before,audit.UNKNOWN_DIGEST)
        operation['body']['provider_state_raw']['management_resolution_digest']='resolution';self.rows['events'].pop()
        with self.assertRaisesRegex(audit.AuditError,'CAS_EVENT_GAP'):audit.validate_core(self.rows,self.before,audit.UNKNOWN_DIGEST)

    def test_safe_errors_never_export_raw_exception_password_or_sql(self):
        self.assertEqual(audit.safe_code(ValueError('password=secret SELECT raw')),'ValueError')
        with self.assertRaisesRegex(audit.AuditError,'DUPLICATE_JSON_KEY'):audit.decode(b'{"x":1,"x":2}')

    def test_actual_original_pytest_coverage_is_four_null_fields_not_null_object(self):
        fixture=json.loads((Path(__file__).parent/'fixtures/d4_stopped_control.json').read_bytes())['files']
        row=fixture['intake/observation.json'];raw=base64.b64decode(row['bytes_base64'],validate=True)
        self.assertEqual(audit.sha(raw),row['sha256'])
        report=json.loads(raw);summary=audit.validate_original_report(report)
        self.assertEqual(summary['original_pytest_coverage'],{'errors':None,'failures':None,'records':None,'skipped':None})
        report['coverage']['pytest']=None
        with self.assertRaisesRegex(audit.AuditError,'COVERAGE_INVENTED'):audit.validate_original_report(report)


if __name__=='__main__':unittest.main(verbosity=2)
