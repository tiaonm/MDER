"""Finite ready-phase guards with explicit fixtures, not real shutdown/DB."""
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
import retire_d4_ready_rc5_services as retire


def fixture():
    runs=['00000000-0000-4000-8000-'+str(i+1).zfill(12) for i in range(4)]
    checks=[{'run_id':None,'name':name,'status':'passed','detail':{'baseline_sha256':retire.SOURCE}} for name in retire.GLOBAL_CHECKS]
    for run in runs:
        for name in retire.PER_RUN_CHECKS:checks.append({'run_id':run,'name':name,'status':'passed','detail':{
            'execution_platform_version':'0.4.0rc5','execution_baseline_sha256':retire.SOURCE}})
    return runs,{'schema':'d4-rc5-final-database-audit/v1','platform_version':'0.4.0rc5','baseline_sha256':retire.SOURCE,'platform_files':46,
        'phase':'first-project','exit_satisfied':True,'fatal_error':None,'summary':{'passed':len(checks),'failed':0},'scope_ids':['explicit-fixture-scope'],
        'run_ids':runs,'runs':[{'run_id':run,'execution_state':'completed','cleanup_state':'cleaned','scope_id':'explicit-fixture-scope'} for run in runs],'checks':checks}


class ReadyTests(unittest.TestCase):
    def test_default_does_no_task_io_and_unbound_phases_refuse_before_io(self):
        with patch.object(retire,'execute',side_effect=AssertionError('execute')),patch.object(Path,'read_bytes',side_effect=AssertionError('read')),redirect_stdout(StringIO()):
            self.assertEqual(retire.main([]),0)
        for phase in ('first-supervisor','final-pair'):
            with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),self.assertRaisesRegex(ValueError,'not bound'):
                retire.execute(phase)

    def test_fixed_phase_selection_never_retires_control_in_first_phase(self):
        runs,_=fixture();proof={'first-supervisor':{'audit':Path('explicit-fixture'),'audit_sha256':'a'*64,'run_ids':runs}}
        with patch.object(retire,'PHASE_PROOFS',proof):
            retire.select_phase('first-supervisor')
            self.assertEqual(retire.SERVICES,(retire.FIRST_SUPERVISOR,))
            self.assertEqual(retire.SUP_ROLE,'supervisor-inventree')
            self.assertNotIn(retire.CONTROL,retire.SERVICES)
        with self.assertRaises(ValueError):retire.select_phase('arbitrary-role')

    def test_actual_final_auditor_check_names_match_required_finite_contract(self):
        base=ast.parse(Path(__file__).with_name('audit_d4_database.py').read_bytes())
        method=next(n for cls in base.body if isinstance(cls,ast.ClassDef) and cls.name=='Audit' for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='audit_run')
        names={n.args[0].value for n in ast.walk(method) if isinstance(n,ast.Call) and isinstance(n.func,ast.Name) and n.func.id=='check' and n.args and isinstance(n.args[0],ast.Constant)}
        names.discard('core_entities_and_registered_project_resolve_in_same_scope')  # failure-only
        self.assertEqual(names,retire.PER_RUN_CHECKS-{name for name in retire.PER_RUN_CHECKS if name.startswith('normal_rc5_')})

    def test_complete_signature_evidence_and_settlement_audit_is_required(self):
        runs,value=fixture()
        with patch.object(retire,'EXPECTED_RUNS',runs,create=True),patch.object(retire,'ACTIVE_PHASE','first-supervisor',create=True):
            retire.validate_audit(value)
            for name in ('signed_resolved_receipt_binds_original_pid_starttime_listener_and_real_cleanup','completion_artifact_set_versions_uploads_have_same_scope_original_bytes',
                'five_levels_two_units_use_exact_action_ledger_and_settle_once','normal_rc5_flow_retest_uses_single_same_scope_source_and_original_observation'):
                changed=deepcopy(value);changed['checks']=[r for r in changed['checks'] if not(r.get('run_id')==runs[0] and r['name']==name)]
                with self.subTest(name=name),self.assertRaisesRegex(ValueError,'per-Run'):retire.validate_audit(changed)
            changed=deepcopy(value);changed['runs'][0]['execution_state']='execution_unknown'
            with self.assertRaisesRegex(ValueError,'unclosed'):retire.validate_audit(changed)

    def test_helper_import_closure_remains_on_original_pinned_directories(self):
        by_name={p.stem:p for p in retire.PINS};pending=['followup_d4_temporary_sigint','d4_management_quiescence','setup_d4_linux'];seen=set()
        while pending:
            name=pending.pop()
            if name in seen:continue
            seen.add(name);self.assertIn(by_name[name].parent,retire.HELPER_DIRECTORIES)
            for node in ast.parse(Path(__file__).with_name(name+'.py').read_bytes()).body:
                if isinstance(node,ast.ImportFrom) and node.module in by_name:pending.append(node.module)
                if isinstance(node,ast.Import):pending.extend(n.name for n in node.names if n.name in by_name)
        self.assertEqual(seen,set(by_name))


if __name__=='__main__':unittest.main()
