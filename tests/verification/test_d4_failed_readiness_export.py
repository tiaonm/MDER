"""Pure fixed failed-report guards; no API, store, target or VM execution."""
from contextlib import redirect_stdout
from copy import deepcopy
import io
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from verification import export_d4_failed_readiness_report as export


def report():
 subject={**export.PINS,'execution_platform_version':'0.4.0rc5','received_at':'2026-10-23T07:50:12Z',
  'target_snapshot_id':'target','provenance_ref':'provenance','source_assurance_ref':'assurance','identity_ref':'identity','driver_revision':'driver'}
 payload={'operation_id':export.OP,'error':'SUPERVISOR_READINESS_FAILED','checks':[],'coverage':{'oas':{'executed':0}}}
 observation={'workspace_id':export.WS,'scope_id':export.SCOPE,'attempt_id':export.ATTEMPT,'related_task_id':export.TASK,
  'committed_at':'2026-10-23T07:50:13Z','occurred_at':subject['received_at'],
  **{k:subject[k] for k in ('target_snapshot_id','provenance_ref','source_assurance_ref')},
  'payload':{'report':payload,'error':'SUPERVISOR_READINESS_FAILED','formal_verdict':None,'entry':'openapi'}}
 run={**export.PINS,'execution_state':'error','cleanup_state':'cleaned','execution_platform_version':'0.4.0rc5',
  'execution_version_source':export.BASELINE,'cleanup':{'confirmed':True}}
 context={'run':run,'observation':observation|{'verified':True},'target':{'snapshot_id':'target','identity_ref':'identity'},'checks':[]}
 return {'run':run,'observation':observation,'context':context,'verification':{'available':True,'manifest':{'kind':'openapi','subject':subject}},'markdown':'original projection'}


def files(value):
 result={export.TASK+'/observation.json':export.canonical(value['observation']['payload']['report'])}
 for i in range(1,6):
  prefix=export.TASK+'/readiness-'+str(i).zfill(2)+'/'
  result.update({prefix+'request.json':export.canonical({'actually_sent':False,'method':'GET','host':'127.0.0.1'}),
   prefix+'response.json':export.canonical({'received':False,'status':None,'missing_reason':'WORKER_CONNECT_FAILED'}),
   prefix+'meta.json':export.canonical({'operation_id':export.OP,'error':'WORKER_CONNECT_FAILED'}),prefix+'body.sha256':b''})
 return result


class FailedExportTests(unittest.TestCase):
 def test_default_performs_no_task_io_or_network(self):
  with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),patch.object(export,'execute',side_effect=AssertionError('execute')),redirect_stdout(io.StringIO()) as output:
   self.assertEqual(export.main([]),0)
  self.assertEqual(json.loads(output.getvalue())['network_requests'],0)

 def test_only_original_error_cleaned_committed_scope_is_eligible(self):
  value=report();self.assertEqual(export.closed_report(value)['operation_id'],export.OP)
  for key,replacement in [('execution_state','completed'),('cleanup_state','pending'),('scope_id','foreign')]:
   bad=deepcopy(value);bad['run'][key]=replacement
   with self.subTest(key=key),self.assertRaises(export.ExportError):export.closed_report(bad)

 def test_missing_observation_unverified_evidence_and_wrong_error_are_rejected(self):
  for mutate in (lambda v:v.update(observation=None),lambda v:v['verification'].update(available=False),
    lambda v:v['observation']['payload'].update(error='other')):
   value=report();mutate(value)
   with self.assertRaises(export.ExportError):export.closed_report(value)

 def test_original_readiness_evidence_cannot_become_contract_checks(self):
  value=report();evidence=files(value);self.assertEqual(len(evidence),21)
  self.assertEqual(export.readiness_files(evidence,value)['formal_checks'],0)
  value['context']['checks']=[{'fake':'check'}]
  with self.assertRaisesRegex(export.ExportError,'UNEXECUTED_CHECKS_REQUIRED'):export.closed_report(value)

 def test_one_missing_file_changed_operation_or_fake_http_success_is_rejected(self):
  value=report()
  for change in ('missing','operation','sent'):
   evidence=files(value);prefix=export.TASK+'/readiness-01/'
   if change=='missing':evidence.pop(prefix+'body.sha256')
   elif change=='operation':evidence[prefix+'meta.json']=export.canonical({'operation_id':'other','error':'WORKER_CONNECT_FAILED'})
   else:evidence[prefix+'request.json']=export.canonical({'actually_sent':True,'method':'GET','host':'127.0.0.1'})
   with self.subTest(change=change),self.assertRaises(export.ExportError):export.readiness_files(evidence,value)

 def test_second_report_may_have_new_generated_markdown_but_no_new_facts(self):
  before=report();after=deepcopy(before);after['markdown']='same renderer new generation UTC'
  self.assertTrue(export.unchanged_report(before,after))
  after['observation']['payload']['report']['checks']=[{'invented':True}]
  with self.assertRaisesRegex(export.ExportError,'OBSERVATION_CHANGED'):export.unchanged_report(before,after)


if __name__=='__main__':unittest.main(verbosity=2)
