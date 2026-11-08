"""Pure guards for the fixed RC6 failed projection; all fabricated bodies are test data."""
from contextlib import redirect_stdout
from copy import deepcopy
import ast
import hashlib
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from verification import export_d4_failed_contract_size_report as export
from verification import collect_d4_failed_contract_size_public as collect


def report():
    subject={**export.PINS,'execution_platform_version':'0.4.0rc6','received_at':'explicit-test-time',
        'target_snapshot_id':'test-target','provenance_ref':'test-provenance',
        'source_assurance_ref':'test-assurance','identity_ref':'test-identity'}
    payload={'operation_id':export.OP,'error':'SUPERVISOR_CONTRACT_SOURCE_UNAVAILABLE',
        'checks':[],'coverage':{'oas':{'executed':0}}}
    observation={'workspace_id':export.WS,'scope_id':export.SCOPE,'attempt_id':export.ATTEMPT,
        'related_task_id':export.TASK,'committed_at':'explicit-test-time','occurred_at':subject['received_at'],
        **{k:subject[k] for k in ('target_snapshot_id','provenance_ref','source_assurance_ref')},
        'payload':{'report':payload,'error':'SUPERVISOR_CONTRACT_SOURCE_UNAVAILABLE',
            'formal_verdict':None,'entry':'openapi'}}
    run={**export.PINS,'execution_state':'error','cleanup_state':'cleaned',
        'execution_platform_version':'0.4.0rc6','execution_version_source':export.BASELINE,
        'cleanup':{'confirmed':True}}
    context={'run':run,'observation':observation|{'verified':True},'checks':[],
        'target':{'snapshot_id':'test-target','identity_ref':'test-identity'}}
    return {'run':run,'observation':observation,'context':context,
        'verification':{'available':True,'manifest':{'kind':'openapi','subject':subject}},'markdown':'test-render'}


def files(value):
    result={export.TASK+'/observation.json':export.canonical(value['observation']['payload']['report'])}
    for key in ('readiness-01','readiness-02','schema'):
        first=key=='readiness-01';schema=key=='schema'
        error='WORKER_CONNECT_FAILED' if first else 'WORKER_HTTP_BODY_TRUNCATED' if schema else None
        body_digest=None if first else hashlib.sha256(('explicit-test-body-'+key).encode()).hexdigest()
        request={'actually_sent':not first,'method':'GET','host':'127.0.0.1'}
        response={'received':not first,'status':None if first else 200,'missing_reason':error,
            'body_available':not first,'body_complete':not first and not schema,
            'captured_bytes':0 if first else 2097152 if schema else 1274,'body_sha256':body_digest,
            'headers':{} if first else {'content-length':'2379012' if schema else '1274','content-type':'application/json'}}
        meta={'operation_id':export.OP,'error':error,'body_available':not first,
            'body_complete':not first and not schema,'body_sha256':body_digest}
        prefix=export.TASK+'/'+key+'/'
        result.update({prefix+'request.json':export.canonical(request),prefix+'response.json':export.canonical(response),
            prefix+'meta.json':export.canonical(meta),prefix+'body.sha256':b'' if first else (body_digest+'\n').encode()})
    return result


def export_result():
    return {'schema':'d4-fixed-failed-contract-size-report-export/v1','run_id':collect.FAILED,
        'operation_id':collect.OP,'scope_id':collect.SCOPE,'workspace_id':collect.WS,'exporter_sha256':collect.EXPORTER_SHA,
        'platform_version':'0.4.0rc6','baseline_sha256':collect.BASELINE,'projection_only':True,
        'original_core_state':'error','original_cleanup_state':'cleaned','formal_run_accepted_as_completed':False,
        'business_actions':0,'report_calls':2,'original_files_unchanged':True,'original_observation_unchanged':True,
        'd4_complete':False,'originals_summary':{'schema_body_complete':False,'schema_captured_bytes':2097152,
            'formal_checks':0,'contract_executed':0},
        'package':{'path':'openapi-'+collect.FAILED+'.zip','sha256':'a'*64}}


class ProjectionTests(unittest.TestCase):
    def test_default_both_tools_perform_zero_task_io(self):
        for module in (export,collect):
            with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),redirect_stdout(io.StringIO()) as output:
                self.assertEqual(module.main([]),0)
            self.assertEqual(json.loads(output.getvalue())['network_requests'],0)

    def test_missing_bindings_fail_before_any_task_io(self):
        with patch.object(export,'CLIENT_SHA',None),patch.object(Path,'read_bytes',side_effect=AssertionError('read')):
            with self.assertRaisesRegex(export.ExportError,'BEFORE_IO'):export.execute()
        with patch.object(collect,'EXPORTER_SHA',None),patch.object(Path,'read_bytes',side_effect=AssertionError('read')):
            with self.assertRaisesRegex(ValueError,'before task IO'):collect.validate_bindings()

    def test_only_original_error_cleaned_committed_run_is_eligible(self):
        self.assertEqual(export.closed_report(report())['operation_id'],export.OP)
        for field,value in [('execution_state','completed'),('cleanup_state','pending'),('scope_id','foreign'),
                ('execution_platform_version','0.4.0rc5')]:
            changed=report();changed['run'][field]=value
            with self.subTest(field=field),self.assertRaises(export.ExportError):export.closed_report(changed)
        for mutate in (lambda v:v.update(observation=None),lambda v:v['verification'].update(available=False),
                lambda v:v['observation']['payload'].update(error='SUPERVISOR_READINESS_FAILED')):
            changed=report();mutate(changed)
            with self.assertRaises(export.ExportError):export.closed_report(changed)

    def test_exact_13_original_files_preserve_prefix_digest_and_zero_checks(self):
        value=report();evidence=files(value);self.assertEqual(len(evidence),13)
        summary=export.contract_size_files(evidence,value)
        self.assertFalse(summary['schema_body_complete'])
        self.assertFalse(summary['raw_schema_in_signed_intake'])
        self.assertFalse(summary['full_schema_reconstructed'])
        self.assertEqual(summary['formal_checks'],summary['contract_executed'],0)
        self.assertEqual(summary['schema_captured_bytes'],2097152)
        self.assertEqual(summary['schema_declared_content_length'],2379012)
        self.assertIn('not the full schema',summary['schema_body_digest_scope'])
        self.assertFalse(any('wire.body' in name or '/contract/' in name for name in evidence))

    def test_missing_file_full_schema_claim_fake_digest_and_changed_operation_reject(self):
        value=report()
        for change in ('missing','complete','size','digest','operation','extra-wire'):
            evidence=files(value);prefix=export.TASK+'/schema/'
            if change=='missing':evidence.pop(prefix+'meta.json')
            elif change=='digest':evidence[prefix+'body.sha256']=b'0'*64+b'\n'
            elif change=='extra-wire':evidence[prefix+'wire.body']=b'explicit-test-prefix'
            else:
                name='meta.json' if change=='operation' else 'response.json';row=json.loads(evidence[prefix+name])
                row[{'complete':'body_complete','size':'captured_bytes','operation':'operation_id'}[change]]= \
                    {'complete':True,'size':2379012,'operation':'foreign'}[change]
                evidence[prefix+name]=export.canonical(row)
            with self.subTest(change=change),self.assertRaises(export.ExportError):export.contract_size_files(evidence,value)

    def test_readiness_and_schema_fetch_never_become_formal_operation(self):
        value=report();value['context']['checks']=[{'fake':'contract-operation'}]
        with self.assertRaisesRegex(export.ExportError,'UNEXECUTED_CHECKS_REQUIRED'):export.closed_report(value)
        value=report();value['observation']['payload']['report']['coverage']['oas']['executed']=1
        with self.assertRaisesRegex(export.ExportError,'UNEXECUTED_CHECKS_REQUIRED'):export.closed_report(value)

    def test_second_report_can_regenerate_text_but_cannot_change_original_facts(self):
        before=report();after=deepcopy(before);after['markdown']='new generation UTC'
        self.assertTrue(export.unchanged_report(before,after))
        after['observation']['payload']['report']['error']='invented-success'
        with self.assertRaises(export.ExportError):export.unchanged_report(before,after)

    def test_exporter_only_calls_authenticated_report_with_fixed_run(self):
        tree=ast.parse(Path(export.__file__).read_bytes())
        calls=[node for node in ast.walk(tree) if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=='mtls_post']
        self.assertEqual(len(calls),1)
        self.assertEqual(ast.literal_eval(calls[0].args[1]),'/report')
        calls=[node for node in ast.walk(tree) if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=='report']
        self.assertEqual(len(calls),2)

    def test_collector_only_allows_exact_failed_export_batch(self):
        good=collect.GUEST+'/report-exports/rc6/failed-contract-size/20261023T083900Z-1234abcd/export-result.json'
        self.assertEqual(collect.export_path(good).name,'export-result.json')
        for value in (good.replace('/rc6/','/rc5/'),good.replace('failed-contract-size','arbitrary'),good.replace('/export-result.json','/../private.json')):
            with self.subTest(value=value),self.assertRaises(ValueError):collect.export_path(value)

    def test_projection_cannot_claim_d4_or_full_contract_completed(self):
        collect.validate_export(export_result())
        for field,value in [('original_core_state','completed'),('formal_run_accepted_as_completed',True),('d4_complete',True),
                ('business_actions',1),('scope_id','foreign'),('exporter_sha256','b'*64)]:
            changed=export_result();changed[field]=value
            with self.subTest(field=field),self.assertRaises(ValueError):collect.validate_export(changed)
        changed=export_result();changed['originals_summary']['schema_body_complete']=True
        with self.assertRaises(ValueError):collect.validate_export(changed)

    def test_failed_client_preserves_only_pytest_completed_and_openapi_error(self):
        value={'schema':'d4-real-project-acceptance/v1','project_ref':'inventree','platform_version':'0.4.0rc6',
            'baseline_sha256':collect.BASELINE,'successful':False,
            'runs':[{'run_id':collect.PYTEST,'entry':'pytest','completed':True},{'run_id':collect.FAILED,'entry':'openapi','completed':False}]}
        collect.validate_failed_client(value)
        value['runs'].append({'run_id':'invented','entry':'flow','completed':True})
        with self.assertRaises(ValueError):collect.validate_failed_client(value)

    def test_actual_33_closeout_checks_cannot_replace_four_or_seven_run_acceptance(self):
        value={'schema':'d4-database-audit/v1','exit_satisfied':True,'checks_passed':33,'checks_failed':0,
            'checks':[{'status':'passed'} for _ in range(33)],'unresolved_scoped_runs':[],
            'scope_ids':[collect.SCOPE],'run_ids':[collect.PYTEST,collect.FAILED],
            'runs':[{'run_id':collect.PYTEST,'entry':'pytest','execution_state':'completed','cleanup_state':'cleaned'},
                {'run_id':collect.FAILED,'entry':'openapi','execution_state':'error','cleanup_state':'cleaned'}]}
        collect.validate_audit(value)
        for change in ('extra','duplicate','unresolved','failed-check'):
            changed=deepcopy(value)
            if change=='extra':changed['run_ids'].append('another')
            elif change=='duplicate':changed['run_ids'].append(collect.PYTEST)
            elif change=='unresolved':changed['unresolved_scoped_runs']=[{'run_id':collect.FAILED}]
            else:changed['checks'][0]['status']='failed'
            with self.subTest(change=change),self.assertRaises(ValueError):collect.validate_audit(changed)

    def test_only_two_fixed_closed_original_supervisor_pairs_are_eligible(self):
        for run,operation,entry,status,error in ((collect.PYTEST,collect.PYTEST_OP,'pytest','finished',None),
                (collect.FAILED,collect.OP,'openapi','failed','SUPERVISOR_CONTRACT_SOURCE_UNAVAILABLE')):
            receipt={'body':{'schema':'d4-supervisor-receipt/v1','workspace_id':collect.WS,'scope_id':collect.SCOPE,
                'run_id':run,'operation_id':operation,'execution_platform_version':'0.4.0rc6',
                'execution_baseline_sha256':collect.BASELINE,'cleanup':{'confirmed':True},'entry':entry,
                'status':status,'error':error,'manifest_digest':'a'*64}}
            journal={'schema':'d4-supervisor-journal/v1','operation_id':operation,'phase':'receipted','manifest_digest':'a'*64}
            collect.validate_supervisor(receipt,journal,run,operation)
            journal['phase']='running'
            with self.assertRaises(ValueError):collect.validate_supervisor(receipt,journal,run,operation)

    def test_exact_unchanged_rc6_public_checker_and_new_exporter_are_pinned(self):
        self.assertEqual(collect.public_module().VERSION,'0.4.0rc6')
        self.assertEqual(collect.sha(Path(export.__file__).read_bytes()),collect.EXPORTER_SHA)
        export.validate_bindings();collect.validate_bindings()


if __name__=='__main__':unittest.main(verbosity=2)
