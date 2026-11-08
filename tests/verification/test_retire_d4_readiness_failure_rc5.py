"""Failed-batch lifecycle guards; no VM, database or service is contacted."""
import ast
from contextlib import redirect_stdout
from copy import deepcopy
from io import StringIO
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
import retire_d4_readiness_failure_rc5 as retire


def fixture():
    checks=[{'name':'fixture-global-'+str(i),'run_id':None,'status':'passed'} for i in range(7)]
    for run in retire.EXPECTED_STATES:
        checks += [{'name':'run_manifest_profile_scope_and_original_release_bound' if i==0 else 'fixture-per-run-'+str(i),
                    'run_id':run,'status':'passed','detail':{'execution_platform_version':'0.4.0rc5','execution_baseline_sha256':retire.SOURCE}} for i in range(13)]
    return {'schema':'d4-database-audit/v1','profile':'d4-linux-private-v1','executed':True,'exit_satisfied':True,'fatal_error':None,
        'checks_passed':33,'checks_failed':0,'unresolved_scoped_runs':[],'run_ids':list(retire.EXPECTED_STATES),'checks':checks,
        'runs':[{'run_id':r,'execution_state':state,'cleanup_state':'cleaned'} for r,state in retire.EXPECTED_STATES.items()]}


class FailureRetirementTests(unittest.TestCase):
    def test_default_is_inert_and_missing_actual_audit_pin_refuses_before_io(self):
        with patch.object(retire,'execute',side_effect=AssertionError('execute')),patch.object(Path,'read_bytes',side_effect=AssertionError('read')),redirect_stdout(StringIO()) as output:
            self.assertEqual(retire.main([]),0)
        self.assertEqual(json.loads(output.getvalue())['shutdown_requests'],0)
        with patch.object(retire,'AUDIT_SHA',None),patch.object(Path,'read_bytes',side_effect=AssertionError('read')),self.assertRaisesRegex(ValueError,'not yet supplied'):
            retire.execute()

    def test_completed_pytest_and_error_openapi_must_stay_distinct(self):
        value=fixture();retire.validate_audit(value)
        changed=deepcopy(value);next(r for r in changed['runs'] if r['execution_state']=='error')['execution_state']='completed'
        with self.assertRaisesRegex(ValueError,'must remain error'):retire.validate_audit(changed)
        changed=deepcopy(value);changed['checks'].pop()
        with self.assertRaises(ValueError):retire.validate_audit(changed)
        changed=deepcopy(value);changed['run_ids'].append('unexecuted-flow')
        with self.assertRaises(ValueError):retire.validate_audit(changed)

    def test_audit_from_another_release_or_unresolved_scope_is_rejected(self):
        value=fixture();value['checks'][7]['detail']['execution_baseline_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'baseline differs'):retire.validate_audit(value)
        value=fixture();value['unresolved_scoped_runs']=['retained']
        with self.assertRaises(ValueError):retire.validate_audit(value)

    def test_actual_ready_pair_is_the_only_fixed_container_set(self):
        self.assertEqual([r['handle']['id'] for r in retire.SERVICES],[
            '2c4129e1fe72425b3c784963ddfe9307cb2828213c4904d7c1aee56e339bcd42',
            'c9ef9909f75b5b4584e0ec9c5da3b1baccafe6e867d83dbf7820fdfa5b60e12a'])
        self.assertEqual([(r['process']['pid'],r['process']['starttime']) for r in retire.SERVICES],[(444624,3045908),(444712,3045936)])
        self.assertTrue(all(r['settings'].name=='settings.ready-v1.json' for r in retire.SERVICES))

    def test_unchanged_original_helper_dependency_closure(self):
        by_name={p.stem:p for p in retire.PINS};pending=['followup_d4_temporary_sigint','d4_management_quiescence','setup_d4_linux'];seen=set()
        while pending:
            name=pending.pop()
            if name in seen:continue
            seen.add(name);self.assertIn(by_name[name].parent,retire.HELPER_DIRECTORIES)
            for node in ast.parse(Path(__file__).with_name(name+'.py').read_bytes()).body:
                if isinstance(node,ast.ImportFrom) and node.module in by_name:pending.append(node.module)
                if isinstance(node,ast.Import):pending.extend(n.name for n in node.names if n.name in by_name)
        self.assertEqual(seen,set(by_name))

    def test_result_explicitly_does_not_claim_d4_or_flow_completed(self):
        tree=ast.parse(Path(retire.__file__).read_bytes())
        values={}
        for node in ast.walk(tree):
            if isinstance(node,ast.Dict):
                for key,value in zip(node.keys,node.values):
                    if isinstance(key,ast.Constant) and key.value in {'d4_complete','flow_executed'} and isinstance(value,ast.Constant):values[key.value]=value.value
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Attribute):self.assertNotIn(node.func.attr,{'stop','kill','terminate','send_signal'})
        self.assertEqual(values,{'d4_complete':False,'flow_executed':False})


if __name__=='__main__':unittest.main()
