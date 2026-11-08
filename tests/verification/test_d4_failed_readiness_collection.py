"""Fixed diagnostic collection guards; no network, API or filesystem task I/O."""
from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from verification import collect_d4_failed_readiness_public as collect

def export_result():
 return {'schema':'d4-fixed-failed-readiness-report-export/v1','run_id':collect.FAILED,'operation_id':collect.OP,
  'scope_id':collect.SCOPE,'workspace_id':collect.WS,'exporter_sha256':collect.EXPORTER_SHA,
  'platform_version':'0.4.0rc5','baseline_sha256':collect.BASELINE,'projection_only':True,'original_core_state':'error',
  'original_cleanup_state':'cleaned','formal_run_accepted_as_completed':False,'business_actions':0,'report_calls':2,
  'original_files_unchanged':True,'original_observation_unchanged':True,'package':{'path':'openapi-'+collect.FAILED+'.zip','sha256':'a'*64}}

class FailureCollectionTests(unittest.TestCase):
 def test_default_has_zero_task_io(self):
  with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),redirect_stdout(io.StringIO()) as output:self.assertEqual(collect.main([]),0)
  self.assertEqual(json.loads(output.getvalue())['network_requests'],0)
 def test_only_exact_failed_export_batch_is_allowed(self):
  good=collect.GUEST+'/report-exports/rc5/failed-readiness/20261023T080000Z-1234abcd/export-result.json'
  self.assertEqual(collect.export_path(good).name,'export-result.json')
  for value in (good.replace('/rc5/','/rc4/'),good.replace('failed-readiness','arbitrary'),good.replace('/export-result.json','/../private.json')):
   with self.subTest(value=value),self.assertRaises(ValueError):collect.export_path(value)
 def test_projection_cannot_be_relabelled_completed_or_use_other_parent(self):
  collect.validate_export(export_result())
  for key,value in [('original_core_state','completed'),('formal_run_accepted_as_completed',True),('business_actions',1),('scope_id','other'),('exporter_sha256','b'*64)]:
   changed=export_result();changed[key]=value
   with self.subTest(key=key),self.assertRaises(ValueError):collect.validate_export(changed)
 def test_original_client_keeps_pytest_completed_and_openapi_failed_without_flow(self):
  value={'schema':'d4-real-project-acceptance/v1','project_ref':'inventree','platform_version':'0.4.0rc5','baseline_sha256':collect.BASELINE,
   'successful':False,'runs':[{'run_id':collect.PYTEST,'entry':'pytest','completed':True},{'run_id':collect.FAILED,'entry':'openapi','completed':False}]}
  collect.validate_failed_client(value);value['runs'][1]['completed']=True
  with self.assertRaises(ValueError):collect.validate_failed_client(value)
 def test_only_the_original_two_run_scope_33_check_audit_is_eligible(self):
  value={'schema':'d4-database-audit/v1','exit_satisfied':True,'checks_passed':33,'checks_failed':0,'scope_ids':[collect.SCOPE],'run_ids':[collect.PYTEST,collect.FAILED]}
  collect.validate_audit(value);value['run_ids'].append('extra-run')
  with self.assertRaises(ValueError):collect.validate_audit(value)
 def test_unchanged_rc5_public_checker_is_pinned_and_importable(self):
  self.assertEqual(collect.public_module().VERSION,'0.4.0rc5')
 def test_only_two_fixed_closed_original_receipt_journal_pairs_are_allowed(self):
  for run,operation,entry,status,error in ((collect.PYTEST,collect.PYTEST_OP,'pytest','finished',None),
    (collect.FAILED,collect.OP,'openapi','failed','SUPERVISOR_READINESS_FAILED')):
   receipt={'body':{'schema':'d4-supervisor-receipt/v1','workspace_id':collect.WS,'scope_id':collect.SCOPE,
    'run_id':run,'operation_id':operation,'execution_platform_version':'0.4.0rc5','execution_baseline_sha256':collect.BASELINE,
    'cleanup':{'confirmed':True},'entry':entry,'status':status,'error':error,'manifest_digest':'a'*64}}
   journal={'schema':'d4-supervisor-journal/v1','operation_id':operation,'phase':'receipted','manifest_digest':'a'*64}
   collect.validate_supervisor(receipt,journal,run,operation)
   for field,value in (('operation_id','other'),('phase','running'),('manifest_digest','b'*64)):
    changed=deepcopy(journal);changed[field]=value
    with self.subTest(run=run,field=field),self.assertRaises(ValueError):collect.validate_supervisor(receipt,changed,run,operation)

if __name__=='__main__':unittest.main(verbosity=2)
