"""This one failed batch retains its states; no VM, SQL connection or shutdown."""
import ast
from contextlib import redirect_stdout
from copy import deepcopy
import hashlib
from io import StringIO
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
import retire_d4_schema_failure_rc6 as retire
import retire_d4_ready_rc6_services as ready
from test_retire_d4_ready_rc6_services import ClosedFixture
from quality_platform.d2_common import canonical,sign,D2Error
from quality_platform.d4_evidence import EvidenceError


def fixture_audit():
    checks=[{'name':name,'run_id':None,'status':'passed','detail':{'baseline_sha256':retire.SOURCE}}
            for name in retire.GLOBAL_CHECKS]
    for run in retire.EXPECTED_RUNS:
        checks.extend({'name':name,'run_id':run,'status':'passed','detail':{
            'execution_platform_version':'0.4.0rc6','execution_baseline_sha256':retire.SOURCE}}
            for name in retire.PER_RUN_CHECKS)
    return {'schema':'d4-database-audit/v1','profile':'d4-linux-private-v1','executed':True,
        'exit_satisfied':True,'fatal_error':None,'checks_failed':0,'checks_passed':33,
        'unresolved_scoped_runs':[],'scope_ids':retire.EXPECTED_SCOPES,'run_ids':retire.EXPECTED_RUNS,
        'runs':[{'run_id':run,'scope_id':retire.EXPECTED_SCOPES[0],'execution_state':state,'cleanup_state':'cleaned'}
                for run,state in retire.EXPECTED_STATES.items()],'checks':checks}


class SchemaFailureRetirementTests(unittest.TestCase):
    def test_default_and_missing_fixed_audit_pin_have_zero_task_io(self):
        with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),redirect_stdout(StringIO()):
            self.assertEqual(retire.main([]),0)
            with patch.object(retire,'AUDIT_SHA',None),self.assertRaisesRegex(ValueError,'not bound'):
                retire.execute()

    def test_exact_two_original_outcomes_and_33_named_audit_records_are_required(self):
        value=fixture_audit();retire.validate_audit(value);retire.require_bindings()
        for change in ('completed-openapi','flow','scope','named-check','baseline','unknown'):
            bad=deepcopy(value)
            if change=='completed-openapi':next(r for r in bad['runs'] if r['execution_state']=='error')['execution_state']='completed'
            elif change=='flow':bad['run_ids'].append('unexecuted-flow')
            elif change=='scope':bad['scope_ids']=['foreign-scope']
            elif change=='named-check':bad['checks'][-1]['name']='substitute-passing-check'
            elif change=='baseline':
                next(r for r in bad['checks'] if r['name']=='run_manifest_profile_scope_and_original_release_bound')['detail']['execution_baseline_sha256']='0'*64
            else:bad['unresolved_scoped_runs']=['retained-unknown']
            with self.subTest(change=change),self.assertRaises(ValueError):retire.validate_audit(bad)

    def test_ready_4_7_guard_remains_unmodified_and_only_actual_new_pair_is_selected(self):
        self.assertEqual([row['handle']['id'] for row in retire.SERVICES],
            ['52f9eb38cf246bc1d9e48c4f23782a5064cc99e41c193a1a86c95e9f0e0b4b0d',
             '036f3be00858ceba036c81c29637de5fd68218701293ac5f3ee5696e9201fc21'])
        self.assertEqual(retire.SERVICES,(ready.CONTROL,ready.FIRST_SUPERVISOR))
        self.assertIsNone(ready.PHASE_PROOFS['first-supervisor']['audit'])
        self.assertIsNone(ready.PHASE_PROOFS['final-pair']['audit'])
        for phase in ('first-supervisor','final-pair'):
            with self.assertRaisesRegex(ValueError,'not bound'):ready.select_phase(phase)

    def test_previously_tested_closeout_branch_and_stop_bounds_are_exactly_reused(self):
        def functions(module):
            tree=ast.parse(Path(module.__file__).read_bytes());result={}
            for node in tree.body:
                if isinstance(node,ast.ClassDef) and node.name=='NormalGate':
                    result['verify_closed']=next(n for n in node.body if isinstance(n,ast.FunctionDef) and n.name=='verify_closed')
                if isinstance(node,ast.FunctionDef) and node.name in {'physical_stop_confirmed','shutdown_once'}:result[node.name]=node
                for child in ast.walk(node):
                    if isinstance(child,ast.Call) and isinstance(child.func,ast.Attribute):
                        self.assertNotIn(child.func.attr,{'stop','kill','terminate','send_signal'})
            return {key:ast.dump(node,include_attributes=False) for key,node in result.items()}
        self.assertEqual(functions(retire),functions(ready))

    def test_two_factory_runs_signed_completed_and_failed_share_real_verified_commit_chain(self):
        original_add=ClosedFixture.add_run
        def add_two(fixture,number):
            if number>=2:return
            original_add(fixture,number)
            if number==0:return
            m=fixture.manifests[-1];run=m['run_id'];op=m['operation_id']
            for kind,key in (('Run','run_id'),('Task','task_id'),('Attempt','attempt_id'),('ExecutionOperation','operation_id')):
                fixture.db.entities[(kind,m[key],fixture.workspace,fixture.scope)]['execution_state']='error'
            fixture.audit['runs'][-1]['execution_state']='error'
            receipt=fixture.db.receipts[op];receipt['envelope']['body']['status']='failed'
            receipt['envelope']=sign(receipt['envelope']['body'],fixture.private)
            receipt['digest']=hashlib.sha256(canonical(receipt['envelope'])).hexdigest()
            for (kind,identifier,ws,scope),body in fixture.db.entities.items():
                if kind=='UploadSessionKey' and body['run_id']==run:body['receipt_digest']=receipt['digest']
                if kind=='CompletionManifestKey' and body['operation_id']==op:body['receipt_digest']=receipt['digest']
            next(r for r in fixture.audit['checks'] if r['run_id']==run and 'signed_resolved_receipt' in r['name'])['detail']['receipt_sha256']=receipt['digest']
        with tempfile.TemporaryDirectory() as directory,patch.object(ClosedFixture,'add_run',add_two):
            root=Path(directory);fixture=ClosedFixture(root)
            for value in fixture.facts.values():
                if value['count']==4:value['count']=2
            runs=[m['run_id'] for m in fixture.manifests]
            gate=retire.NormalGate(root,fixture.gate().q);gate.deadline=time.monotonic()+15
            gate.audit=fixture.audit;gate.control=fixture.gate().control
            with patch.object(retire,'ROOT',root),patch.object(retire,'EXPECTED_RUNS',runs):
                checked=gate.verify_closed(fixture.db,fixture.facts)
                self.assertEqual([checked[r]['execution_state'] for r in runs],['completed','error'])
                self.assertEqual(sum(v['committed_artifacts'] for v in checked.values()),10)
                for change in ('missing-artifact','unsettled','unknown'):
                    db=deepcopy(fixture.db);facts=deepcopy(fixture.facts)
                    if change=='missing-artifact':db.entities.pop(fixture.artifact_keys[0])
                    elif change=='unsettled':db.reservations[runs[1]][0]['settled']=False
                    else:facts['d4_unknowns']['count']=1
                    with self.subTest(change=change),self.assertRaises((ValueError,D2Error,EvidenceError)):
                        gate.verify_closed(db,facts)


if __name__=='__main__':unittest.main(verbosity=2)
