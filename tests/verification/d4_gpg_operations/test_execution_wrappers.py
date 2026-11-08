"""Pure ready-start/project dispatch/progress guards; no VM/API/target run."""
import ast
from contextlib import redirect_stdout
import hashlib,io,json
from pathlib import Path
import unittest
from unittest.mock import patch
from uuid import uuid4
from . import start_first,project_checks,observe

BINDING='/srv/quality-platform-d4-6a76cca0b89a/environment-preparations/rc7-gpg-v1/20261024T113451Z-6ed7b66c/environment-binding.json'
BINDING_SHA='2fb3b9b500d1f509f8ad317640474eb703a19181fd36ddd4f238805eeb8ebd4c'


class WrapperTests(unittest.TestCase):
    def test_defaults_do_not_read_files_or_call_transport(self):
        for module,args in ((start_first,[]),(project_checks,['inventree']),
                (observe,['inventree','--job','project-checks-rc7-gpg-v1-inventree-20261024T120000Z-1234abcd'])):
            with self.subTest(module=module.__name__),patch.object(Path,'read_bytes',side_effect=AssertionError('read')),patch.object(module,'run_python',side_effect=AssertionError('network')),redirect_stdout(io.StringIO()) as out:
                self.assertEqual(module.main(args),0)
            self.assertTrue(json.loads(out.getvalue())['prepared_only'])

    def test_missing_or_foreign_pending_closure_rejects_before_reads(self):
        for path,digest in ((None,None),('/tmp/result.json','a'*64),(start_first.ROOT+'/operator-events/../result.json','a'*64)):
            with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),self.assertRaises(ValueError):start_first.build(path,digest)

    def test_start_first_binds_pending_real_source_and_checks_absence_before_creation(self):
        path=start_first.ROOT+'/operator-events/20261024T120000Z-1234abcd/result.json'
        source=start_first.build(path,'a'*64);ast.parse(source)
        retire=Path(__file__).with_name('retire_pending.py').read_bytes()
        self.assertEqual(start_first.RETIRER_SHA,hashlib.sha256(retire).hexdigest())
        self.assertLess(source.index('completed-shutdown-intent.json'),source.index('operator.start()'))
        self.assertLess(source.index('absent_owned_inspect(inspector.docker'),source.index('operator.start()'))
        self.assertIn('716560',source);self.assertIn('4984292',source)
        self.assertIn('716664',source);self.assertIn('4984352',source)
        self.assertNotIn("['stop'",source);self.assertNotIn('kill(',source)

    def test_missing_ready_binding_rejects_before_loading_template_files(self):
        with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),self.assertRaisesRegex(ValueError,'before task IO'):
            project_checks.build('inventree')

    def test_original_verifier_and_new_namespace_keep_three_entry_outer_bound(self):
        source=project_checks.build('inventree',environment_binding=BINDING,environment_binding_sha256=BINDING_SHA)
        ast.parse(source)
        self.assertIn('timeout=6000',source);self.assertIn('time.monotonic()+6015',source)
        self.assertIn('acceptance/rc7-gpg-v1',source);self.assertIn('store/rc7-gpg-v1',source)
        self.assertIn('client-secrets/rc7-gpg-v1',source);self.assertIn('normal-runtime-rc7-gpg-v1',source)
        self.assertIn('ce788650a80910b88ed08af96f1f71f0b9aacfc9c82ef069d08ae76d08624da8',source)
        self.assertIn('gpg_binding.validate_environment_binding',source)
        self.assertNotIn('acceptance/rc7\'',source)
        self.assertNotIn('/var/run/docker.sock,dst=',source)

    def test_explicit_flow_retest_keeps_canonical_binding_and_2100_bound(self):
        run=str(uuid4());source=project_checks.build('inventree',run,BINDING,BINDING_SHA);ast.parse(source)
        self.assertIn('timeout=2100',source);self.assertIn('time.monotonic()+2115',source)
        self.assertIn(run,source);self.assertIn("['--entry','flow','--baseline-run-id'",source)
        for project,baseline in (('paperless',run),('inventree','not-canonical'),('unregistered',None)):
            with self.subTest(project=project),self.assertRaises((ValueError,TypeError)):project_checks.build(project,baseline,BINDING,BINDING_SHA)

    def test_observer_cannot_select_old_or_unbound_batch(self):
        with patch.object(observe,'run_python',side_effect=AssertionError('network')),self.assertRaises(AssertionError):
            observe.main(['inventree','--job','project-checks-rc7-inventree-20261024T120000Z-1234abcd','--execute'])


if __name__=='__main__':unittest.main(verbosity=2)
