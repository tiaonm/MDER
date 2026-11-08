"""Pure deployment/foundation guards; no VM, daemon, service or target calls."""
import ast
from contextlib import redirect_stdout
import io,json
from pathlib import Path,PurePosixPath
import tarfile
import unittest
from unittest.mock import patch
from . import deploy,operate,sequence,transport,gpg_binding as b


class FoundationTests(unittest.TestCase):
    def test_defaults_are_inert_before_task_reads_or_transport(self):
        for module,args in ((deploy,[]),(operate,['prepare-inputs']),(sequence,[])):
            with self.subTest(module=module.__name__),patch.object(Path,'read_bytes',side_effect=AssertionError('task read')),patch.object(transport,'run_python',side_effect=AssertionError('network')),redirect_stdout(io.StringIO()) as output:
                self.assertEqual(module.main(args),0)
            self.assertTrue(json.loads(output.getvalue())['prepared_only'])

    def test_fresh_environment_keeps_original_release_and_fixed_database(self):
        self.assertEqual(operate.VERSION,b.VERSION)
        self.assertEqual(operate.BASELINE,b.BASELINE)
        self.assertEqual(operate.EXPECTED_FILES,46)
        self.assertIsNone(operate.PENDING_SHA)
        self.assertIn("'dbname':'quality_d4_rc7_gpg_v1'",operate.CREATE_DATABASE)
        source=Path(operate.__file__).read_text(encoding='utf-8')
        self.assertIn('PENDING_SHA=published["pending_registry"]["sha256"]',source)
        self.assertIn('control-preflight/rc7-gpg-v1',source)
        self.assertIn('environment-preparations/rc7-gpg-v1',source)
        self.assertNotIn('operator/normal-runtime-rc7-v2',source)
        self.assertIn('pending = protected.NEW_REGISTRY',source)
        self.assertNotIn('pending-rc7-gpg-v1-v1.json',source)
        self.assertEqual(b.NEW_REGISTRY,b.ROOT/'registries/pending-rc7-gpg-v1.json')
        publisher=Path(__file__).with_name('prepare_inputs.py').read_text(encoding='utf-8')
        self.assertIn('files[b.NEW_REGISTRY]',publisher)

    def test_missing_ready_image_or_preflight_reject_before_task_io(self):
        with patch.object(Path,'read_bytes',side_effect=AssertionError('task read')),self.assertRaisesRegex(RuntimeError,'BEFORE_IO'):
            operate.main(['prepare-ready','--baseline-sha256',b.BASELINE,'--execute'])
        with patch.object(Path,'mkdir',side_effect=AssertionError('task write')),self.assertRaisesRegex(AssertionError,'before IO'):
            sequence.main(['ready','--execute'])

    def test_real_dispatch_ack_never_claims_phase_success_or_cleanup(self):
        original={'exit_code':0,'timed_out':False,'diagnostics':'explicit-test-transport',
            'stdout':json.dumps({'launched':True,'job':str(b.ROOT/'operator-jobs/normal-rc7-gpg-v1-prepare-inputs-20261024T120000Z-1234abcd')})}
        captured=[]
        def fake(script,**kwargs):
            ast.parse(script);captured.append(script);return original
        with patch.object(transport,'run_python',side_effect=fake),redirect_stdout(io.StringIO()) as output:
            self.assertEqual(operate.main(['prepare-inputs','--baseline-sha256',b.BASELINE,'--execute']),0)
        value=json.loads(output.getvalue());self.assertTrue(value['dispatch_only']);self.assertIs(value['phase_completed'],False)
        self.assertNotIn('cleanup_confirmed',value);self.assertEqual(len(captured),1)

    def test_mount_guard_denies_actual_root_and_preserves_empty_stage_alias(self):
        root=PurePosixPath(operate.ROOT)
        with self.assertRaises(RuntimeError):operate.validate_mount(root,root,True)
        stage=root/'operator-jobs/normal-rc7-gpg-v1-prepare-profile-20261024T120000Z-1234abcd/profile-root'
        self.assertTrue(operate.validate_mount(stage,root,True,stage=stage)['writable'])
        with self.assertRaises(RuntimeError):operate.validate_mount(stage,root,False,stage=stage)

    def test_deployment_archive_is_exact_new_closure_and_verifier_is_original(self):
        archive,mapping=deploy.payload();prefix=b.TOOL_ROOT.relative_to(b.ROOT).as_posix()+'/'
        self.assertTrue(all('\\' not in name for name in mapping))
        with tarfile.open(fileobj=io.BytesIO(archive),mode='r:gz') as bundle:
            members=bundle.getmembers();self.assertEqual(len(members),len(mapping));self.assertTrue(all(i.isfile() and i.name.startswith(prefix) for i in members))
            for item in members:self.assertEqual(b.sha(bundle.extractfile(item).read()),mapping[item.name])
        self.assertEqual(mapping[prefix+'run_d4_checks.py'],'ce788650a80910b88ed08af96f1f71f0b9aacfc9c82ef069d08ae76d08624da8')
        script=deploy.script(archive,mapping);ast.parse(script)
        self.assertIn("with p.open('xb')",script);self.assertIn('not tools.exists()',script)
        self.assertNotIn('subprocess',script)

    def test_compiled_worker_and_foundation_sequence_keep_no_retry_boundary(self):
        ast.parse(operate.WORKER)
        self.assertIn('prepare-inputs',operate.PHASES)
        source=Path(sequence.__file__).read_text(encoding='utf-8')
        self.assertIn("phases=('prepare-inputs','prepare-profile','create-fresh-db','migrate','bootstrap','start-pending','preflight')",source)
        self.assertNotIn('stop(',source)
        self.assertIn('no phase retry',source)


if __name__=='__main__':unittest.main(verbosity=2)
