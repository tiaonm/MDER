"""Pure future-bound lifecycle guards; synthetic audit rows are test fixtures."""
from contextlib import redirect_stdout
from copy import deepcopy
import io,json
from pathlib import Path
import unittest
from unittest.mock import patch
from uuid import uuid4
from . import retire_ready as retire
from . import start_second


class ReadyLifecycleTests(unittest.TestCase):
    def test_unbound_four_or_seven_run_proofs_deny_before_task_io(self):
        for phase in ('first-supervisor','final-pair'):
            with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),self.assertRaisesRegex(ValueError,'no task IO'):
                retire.execute(phase)
        with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),self.assertRaisesRegex(ValueError,'before task IO'):
            start_second.build(None,None)

    def test_both_default_lifecycle_entries_are_inert(self):
        for module in (retire,start_second):
            with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),redirect_stdout(io.StringIO()) as out:
                self.assertEqual(module.main([]),0)
            self.assertTrue(json.loads(out.getvalue())['prepared_only'])

    def test_real_first_pair_and_original_release_are_bound_to_new_roots(self):
        self.assertEqual(retire.CONTROL['handle']['id'],start_second.CONTROL['id'])
        self.assertEqual(retire.CONTROL['process'],{'pid':728701,'starttime':5060295})
        self.assertEqual(retire.FIRST_SUPERVISOR['process'],{'pid':728794,'starttime':5060341})
        retire.bound_service(retire.CONTROL,'control');retire.bound_service(retire.FIRST_SUPERVISOR,'supervisor-inventree')
        self.assertIsNone(retire.FINAL_SUPERVISOR)
        self.assertEqual(retire.ENVIRONMENT_SHA,'c9ea6276df3a7fc0f72061be4020950efa273f9fd031daf0a81564dbe6769203')
        self.assertEqual(len(retire.PER_RUN_CHECKS),17);self.assertEqual(len(retire.GLOBAL_CHECKS),12)
        self.assertEqual(4*len(retire.PER_RUN_CHECKS)+len(retire.GLOBAL_CHECKS),80)
        self.assertEqual(7*len(retire.PER_RUN_CHECKS)+len(retire.GLOBAL_CHECKS),131)

    def test_actual_named_oracle_provenance_and_closed_state_checks_cannot_be_omitted(self):
        runs=[str(uuid4()) for _ in range(4)];scope=str(uuid4())
        checks=[{'name':name,'run_id':None,'status':'passed','detail':{'baseline_sha256':retire.SOURCE}}
            for name in retire.GLOBAL_CHECKS]
        for run in runs:
            checks.extend({'name':name,'run_id':run,'status':'passed','detail':{'execution_platform_version':'0.4.0rc7',
                'execution_baseline_sha256':retire.SOURCE}} for name in retire.PER_RUN_CHECKS)
        value={'schema':'d4-rc7-gpg-final-database-audit/v1','platform_version':'0.4.0rc7','baseline_sha256':retire.SOURCE,
            'platform_files':46,'phase':'first-project','exit_satisfied':True,'fatal_error':None,'summary':{'passed':80,'failed':0},
            'auditor_sha256':retire.AUDITOR_SHA,'scope_ids':[scope],'run_ids':runs,'checks':checks,
            'runs':[{'run_id':run,'scope_id':scope,'execution_state':'completed','cleanup_state':'cleaned'} for run in runs]}
        with patch.object(retire,'ACTIVE_PHASE','first-supervisor',create=True),patch.object(retire,'EXPECTED_RUNS',runs,create=True),patch.object(retire,'EXPECTED_SCOPES',[scope],create=True):
            retire.validate_audit(value)
            for change in ('junit','provenance','state','extra'):
                changed=deepcopy(value)
                if change in {'junit','provenance'}:
                    name='normal_rc7_gpg_original_pytest_node_really_passes_without_junit_errors_or_skips' if change=='junit' else 'approved_gpg_environment_official_debs_and_original_python_files_bound'
                    changed['checks']=[row for row in changed['checks'] if row['name']!=name]
                    changed['summary']['passed']=len(changed['checks'])
                elif change=='state':changed['runs'][0]['execution_state']='error'
                else:changed['run_ids'].append(str(uuid4()))
                with self.subTest(change=change),self.assertRaises(ValueError):retire.validate_audit(changed)


if __name__=='__main__':unittest.main(verbosity=2)
