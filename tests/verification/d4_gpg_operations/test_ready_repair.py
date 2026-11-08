"""Pure exact ready-v2 repair checks; no daemon, VM, service or target calls."""
import ast
from contextlib import redirect_stdout
import hashlib,io,json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from . import operate_ready_v2 as ready


def output_statements(path):
    tree=ast.parse(path.read_bytes())
    for node in ast.walk(tree):
        if isinstance(node,ast.FunctionDef) and node.name=='guest_host':
            for branch in ast.walk(node):
                if isinstance(branch,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='output' for t in branch.targets) \
                        and isinstance(branch.value,ast.BinOp) and isinstance(branch.value.right,ast.Constant) \
                        and branch.value.right.value=='environment-preparations/rc7-gpg-v1':
                    line=branch.lineno
                    matches=[item for item in ast.walk(node) if isinstance(item,ast.Expr) and item.lineno==line
                        and isinstance(item.value,ast.Call) and isinstance(item.value.func,ast.Attribute)
                        and isinstance(item.value.func.value,ast.Name) and item.value.func.value.id=='output'
                        and item.value.func.attr=='mkdir']
                    if len(matches)!=1:raise AssertionError('actual environment mkdir missing')
                    return [branch,matches[0]]
    raise AssertionError('actual environment output statements missing')


class ReadyRepairTests(unittest.TestCase):
    def test_default_does_not_read_or_dispatch(self):
        with patch.object(Path,'read_bytes',side_effect=AssertionError('task read')),redirect_stdout(io.StringIO()) as out:
            self.assertEqual(ready.main(['prepare-ready']),0)
        self.assertTrue(json.loads(out.getvalue())['prepared_only'])

    def test_only_ready_two_phases_are_available(self):
        self.assertEqual(ready.PHASES,('prepare-ready','publish-ready'))
        with redirect_stdout(io.StringIO()),self.assertRaises(SystemExit):ready.main(['prepare-profile'])

    def test_actual_missing_parent_failure_and_new_code_are_exercised_in_temp_directory(self):
        old=Path(__file__).resolve().parent.parent/'d4_gpg_v1/operate.py'
        with TemporaryDirectory() as directory:
            root=Path(directory)
            for path,failed in ((old,True),(Path(ready.__file__),False)):
                module=ast.fix_missing_locations(ast.Module(body=output_statements(path),type_ignores=[]))
                if failed:
                    with self.assertRaises(FileNotFoundError):exec(compile(module,'original-output-statements','exec'),{'root':root})
                else:exec(compile(module,'ready-v2-output-statements','exec'),{'root':root})
            self.assertTrue((root/'environment-preparations/rc7-gpg-v1').is_dir())

    def test_new_patch_keeps_core_and_frozen_platform_bindings(self):
        old=Path(__file__).resolve().parent.parent/'d4_gpg_v1/operate.py'
        self.assertEqual(hashlib.sha256(old.read_bytes()).hexdigest(),'f82b3ef0f701885e84a1acbdf572a0ae170d4306f962937b2e91a2387416728b')
        self.assertEqual(ready.VERSION,'0.4.0rc7');self.assertEqual(ready.EXPECTED_FILES,46)
        source=Path(ready.__file__).read_text(encoding='utf-8')
        self.assertIn('pending = protected.NEW_REGISTRY',source)
        self.assertNotIn('pending-rc7-gpg-v1-v1.json',source)
        self.assertIn('operator/normal-runtime-rc7-gpg-v1',source)
        self.assertIn('traceback.print_exc(file=sys.stderr)',source)
        self.assertNotIn('traceback.format_exc()',source)

    def test_real_new_gpg_reference_is_required_before_task_reads(self):
        with patch.object(Path,'read_bytes',side_effect=AssertionError('task read')),self.assertRaisesRegex(RuntimeError,'BEFORE_IO'):
            ready.main(['prepare-ready','--baseline-sha256',ready.BASELINE,'--execute'])


if __name__=='__main__':unittest.main(verbosity=2)
