# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Actual second-start producer bindings and fixed final-pair consumer guards."""
import ast
from copy import deepcopy
from contextlib import redirect_stdout
import hashlib,io,json
from pathlib import Path
import unittest
from unittest.mock import patch
from . import retire_final_pair as final
from . import retire_final_template_v2 as template
from . import finish_final as wrapper

PUBLIC=Path(__file__).resolve().parents[3]/'runtime/d4/environment/20261024T121216Z-start-gpg-v1-second-after-metadata-finalization-de2a3e5f/stdout.txt'
PUBLIC_SHA='4e48b3218a16b73b693f674b50ba987e9320938aa20063e2134a895d217337d6'
WORKSPACE=Path(__file__).resolve().parents[3]
SELECTION=WORKSPACE/'runtime/d4/final-selections/rc7-gpg-v1/both-projects.json'
AUDIT=WORKSPACE/'runtime/d4/rc7-gpg-final-public/20261024T121650Z-normal-a093b7c6/originals/environment/database-audits/rc7-gpg-v1/both-projects/20261024T121559Z-54d9e17c/result.json'
AUDIT_SHA='9e5eb41b0f3868b01dd0a4666fb84e837cdaf1931e377b3f0b7cebbabd757761'

class FinalPairBindingTests(unittest.TestCase):
    def test_actual_second_start_output_matches_every_final_supervisor_field(self):
        raw=PUBLIC.read_bytes();self.assertEqual(hashlib.sha256(raw).hexdigest(),PUBLIC_SHA)
        producer=json.loads(raw.decode('utf-8').splitlines()[-1])
        self.assertEqual(producer['first_metadata_finalization_sha256'],'a15a07af573280e2f2f7575b1e182481f8031b2fa0f9b36df54206e90742528d')
        self.assertEqual(producer['original_retirement_operator_sha256'],'8ae51809a07b890127ea920a00226e0c220fe35c198ba88a4ced4869b25c3c6e')
        self.assertEqual(producer['metadata_finalizer_source_sha256'],'4a6ea7d957a8aa1af370332fd952611c1ed59874765bb48c1e47a388b9dc98a9')
        row=producer['service_bindings'][0]
        actual={key:str(value) if key in {'settings','events'} else value for key,value in final.FINAL_SUPERVISOR.items()}
        if sys_platform_windows():
            for key in ('settings','events'):actual[key]=actual[key].replace('\\','/')
        self.assertEqual(actual,row)
        final.bound_service(final.FINAL_SUPERVISOR,'supervisor-paperless')
        self.assertEqual(final.CONTROL,template.CONTROL)

    def test_default_is_inert_and_missing_final_audit_refuses_before_io(self):
        for module in (final,wrapper):
            with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),redirect_stdout(io.StringIO()) as out:
                self.assertEqual(module.main([]),0)
            self.assertTrue(json.loads(out.getvalue())['prepared_only'])
        empty={'first-supervisor':dict(final.PHASE_PROOFS['first-supervisor']),
            'final-pair':{'audit':None,'audit_sha256':None,'run_ids':None,'scope_ids':None}}
        with patch.object(final,'PHASE_PROOFS',empty),patch.object(Path,'read_bytes',side_effect=AssertionError('read')),self.assertRaisesRegex(ValueError,'no task IO'):
            final.execute('final-pair')

    def test_short_wrapper_executes_only_the_actual_pinned_final_phase(self):
        self.assertEqual(wrapper.RETIRER_SHA,hashlib.sha256(Path(final.__file__).read_bytes()).hexdigest())
        tree=ast.parse(wrapper.SCRIPT.replace('RETIRER_SHA_VALUE',repr(wrapper.RETIRER_SHA)))
        argv=next(n for n in ast.walk(tree) if isinstance(n,ast.Assign)
            and any(isinstance(t,ast.Attribute) and t.attr=='argv' for t in n.targets))
        self.assertEqual([n.value for n in argv.value.elts[1:]],['--phase','final-pair','--execute'])
        self.assertFalse(any(isinstance(n,ast.Call) and isinstance(n.func,ast.Attribute)
            and n.func.attr in {'stop','kill','retire','shutdown_once'} for n in ast.walk(tree)))

    def test_final_consumer_keeps_template_gates_and_cgroup_log_code_exactly(self):
        def normalized(path):
            tree=ast.parse(Path(path).read_bytes())
            tree.body=[n for n in tree.body if not (isinstance(n,ast.Assign)
                and any(isinstance(t,ast.Name) and t.id in {'FINAL_SUPERVISOR','PHASE_PROOFS'} for t in n.targets))]
            return ast.dump(tree,include_attributes=False)
        self.assertEqual(normalized(final.__file__),normalized(template.__file__))
        self.assertEqual(hashlib.sha256(Path(template.__file__).read_bytes()).hexdigest(),'b64203905c8e81bb2129708b0965083b50da1b2fde3ada8146cea8d4c9cf5f54')
        self.assertEqual(7*len(final.PER_RUN_CHECKS)+len(final.GLOBAL_CHECKS),131)
        self.assertEqual(final.SOURCE,'8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53')

    def test_actual_131_audit_selector_and_final_consumer_bind_exact_seven_runs_two_scopes(self):
        raw=SELECTION.read_bytes();self.assertEqual(hashlib.sha256(raw).hexdigest(),'ae2dbc0f6c3b2edc441cd96d349796b8720f6f751195f51b561a1ed960661208')
        selection=json.loads(raw);audit_raw=AUDIT.read_bytes();self.assertEqual(hashlib.sha256(audit_raw).hexdigest(),AUDIT_SHA)
        audit=json.loads(audit_raw);final.select_phase('final-pair')
        runs=[row['run_id'] for key in ('inventree','paperless') for row in selection['projects'][key]['runs']]
        scopes=[selection['projects'][key]['scope_id'] for key in ('inventree','paperless')]
        self.assertEqual(final.EXPECTED_RUNS,runs);self.assertEqual(final.EXPECTED_SCOPES,scopes)
        self.assertEqual(final.AUDIT_SHA,AUDIT_SHA);self.assertEqual(final.validate_audit(audit),audit)
        self.assertEqual(audit['summary'],{'passed':131,'failed':0})
        self.assertEqual([r['role'] for r in final.SERVICES],['control','supervisor-paperless'])
        self.assertEqual(final.GLOBAL,final.ROOT/'service-handles/ready-rc7-gpg-v1-final-pair-mtls-shutdown.pending.json')

    def test_actual_audit_missing_junit_provenance_extra_run_or_bad_state_refused(self):
        value=json.loads(AUDIT.read_bytes());final.select_phase('final-pair')
        for mutation in ('junit','provenance','extra_run','state','execution_source'):
            changed=deepcopy(value)
            if mutation in {'junit','provenance'}:
                name='normal_rc7_gpg_original_pytest_node_really_passes_without_junit_errors_or_skips' if mutation=='junit' else 'approved_gpg_environment_official_debs_and_original_python_files_bound'
                changed['checks']=[row for row in changed['checks'] if row['name']!=name]
                changed['summary']['passed']=len(changed['checks'])
            elif mutation=='extra_run':changed['run_ids'].append('00000000-0000-4000-8000-000000000001')
            elif mutation=='state':changed['runs'][-1]['execution_state']='error'
            else:
                selected=next(row for row in changed['checks'] if row['name']=='run_manifest_profile_scope_and_original_release_bound')
                selected['detail']['execution_baseline_sha256']='a'*64
            with self.subTest(mutation=mutation),self.assertRaises(ValueError):final.validate_audit(changed)

def sys_platform_windows():
    import sys
    return sys.platform=='win32'

if __name__=='__main__':unittest.main(verbosity=2)
