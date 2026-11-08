"""Finite failure closeout guards; fixtures never represent real acceptance."""
import ast
from contextlib import redirect_stdout
from copy import deepcopy
import hashlib
from io import StringIO
import json
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parent/'platform/src')]
import export_d4_failed_paperless_initialization as export
import collect_d4_failed_paperless_public as collect
import retire_d4_paperless_failure_rc7 as retire
import retire_d4_ready_rc7_services as ready
import retire_d4_schema_failure_rc6 as old
from test_d4_failed_contract_size_projection import report as old_report
from test_retire_d4_ready_rc7_services import ClosedFixture
from quality_platform.d2_common import canonical,sign,D2Error
from quality_platform.d4_evidence import EvidenceError

def report():
    value=old_report()
    text=json.dumps(value)
    import export_d4_failed_contract_size_report as previous
    for key in export.PINS:text=text.replace(previous.PINS[key],export.PINS[key])
    text=text.replace(previous.BASELINE,export.BASELINE).replace('0.4.0rc6','0.4.0rc7')
    return json.loads(text.replace('SUPERVISOR_CONTRACT_SOURCE_UNAVAILABLE','SUPERVISOR_INITIALIZATION_FAILED'))

def audit():
    checks=[{'name':n,'run_id':None,'status':'passed','detail':{'baseline_sha256':retire.SOURCE}} for n in retire.GLOBAL_CHECKS]
    for r in retire.EXPECTED_RUNS:
        checks.extend({'name':n,'run_id':r,'status':'passed','detail':{'execution_platform_version':'0.4.0rc7','execution_baseline_sha256':retire.SOURCE}} for n in retire.PER_RUN_CHECKS)
    return {'schema':'d4-database-audit/v1','profile':'d4-linux-private-v1','executed':True,'exit_satisfied':True,
        'checks_failed':0,'checks_passed':85,'unresolved_scoped_runs':[],'scope_ids':retire.EXPECTED_SCOPES,
        'run_ids':retire.EXPECTED_RUNS,'checks':checks,'runs':[{'run_id':r,'scope_id':retire.EXPECTED_SCOPE_BY_RUN[r],
        'execution_state':s,'cleanup_state':'cleaned'} for r,s in retire.EXPECTED_STATES.items()]}

class FailureCloseoutTests(unittest.TestCase):
    def test_defaults_do_no_task_io_or_shutdown(self):
        with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),redirect_stdout(StringIO()):
            self.assertEqual(export.main([]),0);self.assertEqual(collect.main([]),0);self.assertEqual(retire.main([]),0)

    def test_failed_projection_requires_original_error_cleaned_and_no_fabricated_http(self):
        value=report();export.closed_report(value)
        original={export.TASK+'/observation.json':export.canonical(value['observation']['payload']['report'])}
        summary=export.initialization_failure_files(original,value)
        self.assertEqual(summary['target_http_requests'],0);self.assertEqual(summary['formal_checks'],0)
        for key,new in [('execution_state','completed'),('cleanup_state','pending'),('scope_id','foreign')]:
            bad=deepcopy(value);bad['run'][key]=new
            with self.subTest(key=key),self.assertRaises(export.ExportError):export.closed_report(bad)
        for extra in ('schema/request.json','contract/source.json','wire.body'):
            with self.subTest(extra=extra),self.assertRaises(export.ExportError):
                export.initialization_failure_files(original|{export.TASK+'/'+extra:b'fabricated'},value)

    def test_new_projection_cannot_rewrite_original_observation(self):
        before=report();after=deepcopy(before);after['markdown']='new generation time'
        self.assertTrue(export.unchanged_report(before,after))
        after['observation']['payload']['error']='invented-success'
        with self.assertRaises(export.ExportError):export.unchanged_report(before,after)
        tree=ast.parse(Path(export.__file__).read_bytes())
        calls=[n for n in ast.walk(tree) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='mtls_post']
        self.assertEqual(len(calls),1);self.assertEqual(ast.literal_eval(calls[0].args[1]),'/report')

    def test_shutdown_requires_exact_six_closed_runs_and_85_named_audit_checks(self):
        retire.require_bindings();retire.validate_audit(audit())
        for change in ('fake-pass','extra-run','wrong-scope','missing-check','unresolved','baseline'):
            bad=deepcopy(audit())
            if change=='fake-pass':bad['runs'][-1]['execution_state']='completed'
            elif change=='extra-run':bad['run_ids']=bad['run_ids']+['never-run-flow']
            elif change=='wrong-scope':bad['runs'][-1]['scope_id']=retire.EXPECTED_SCOPES[1]
            elif change=='missing-check':bad['checks'][-1]['name']='replacement'
            elif change=='unresolved':bad['unresolved_scoped_runs']=['unresolved']
            else:next(r for r in bad['checks'] if r['name']=='run_manifest_profile_scope_and_original_release_bound')['detail']['execution_baseline_sha256']='0'*64
            with self.subTest(change=change),self.assertRaises(ValueError):retire.validate_audit(bad)

    def test_original_seven_run_exit_and_no_signal_stop_rules_remain_separate(self):
        self.assertIsNone(ready.PHASE_PROOFS['final-pair']['audit'])
        with self.assertRaises(ValueError):ready.select_phase('final-pair')
        self.assertEqual([r['handle']['id'] for r in retire.SERVICES],['c441d1bf1bd8fb6991d67e606d85d48e0e869ee6e4901d3cbc82f551c4ea787b','4ad775694721b2ff699c65cdec2b1727f18daef1f21854957824f7c0d163f69c'])
        def functions(module):
            return {n.name:ast.dump(n,include_attributes=False) for n in ast.parse(Path(module.__file__).read_bytes()).body
                if isinstance(n,ast.FunctionDef) and n.name in {'physical_stop_confirmed','shutdown_once'}}
        self.assertEqual({k:v.replace('RC7','RC6') for k,v in functions(retire).items()},functions(old))

    def test_six_real_factory_receipt_signatures_and_committed_bytes_reject_tampering(self):
        temporary=HERE.parent/'runtime/d4/test-fixtures';temporary.mkdir(parents=True,exist_ok=True)
        with tempfile.TemporaryDirectory(dir=temporary) as d:
            root=Path(d);fixture=ClosedFixture(root);fixture.add_run(4);fixture.add_run(5)
            for v in fixture.facts.values():
                if v['count']==4:v['count']=6
            m=fixture.manifests[-1];op=m['operation_id'];run=m['run_id']
            for kind,key in (('Run','run_id'),('Task','task_id'),('Attempt','attempt_id'),('ExecutionOperation','operation_id')):
                fixture.db.entities[(kind,m[key],fixture.workspace,fixture.scope)]['execution_state']='error'
            fixture.audit['runs'][-1]['execution_state']='error'
            receipt=fixture.db.receipts[op];receipt['envelope']['body']['status']='failed';receipt['envelope']=sign(receipt['envelope']['body'],fixture.private)
            receipt['digest']=hashlib.sha256(canonical(receipt['envelope'])).hexdigest()
            for (kind,identifier,ws,scope),body in fixture.db.entities.items():
                if kind=='UploadSessionKey' and body['run_id']==run:body['receipt_digest']=receipt['digest']
                if kind=='CompletionManifestKey' and body['operation_id']==op:body['receipt_digest']=receipt['digest']
            next(r for r in fixture.audit['checks'] if r['run_id']==run and 'signed_resolved_receipt' in r['name'])['detail']['receipt_sha256']=receipt['digest']
            gate=retire.NormalGate(root,fixture.gate().q);gate.deadline=time.monotonic()+15;gate.audit=fixture.audit;gate.control=fixture.gate().control
            with patch.object(retire,'ROOT',root),patch.object(retire,'EXPECTED_RUNS',[m['run_id'] for m in fixture.manifests]):
                self.assertEqual(len(gate.verify_closed(fixture.db,fixture.facts)),6)
                fixture.db.receipts[op]['envelope']['body']['status']='finished'
                with self.assertRaises((ValueError,D2Error,EvidenceError)):gate.verify_closed(fixture.db,fixture.facts)

if __name__=='__main__':unittest.main(verbosity=2)
