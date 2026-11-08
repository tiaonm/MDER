"""Future final-pair log completeness; no service operations or guessed IDs."""
import ast
from contextlib import redirect_stdout
import io,json
from pathlib import Path
import unittest
from unittest.mock import patch
from . import retire_final_template_v2 as future

class FinalCgroupLoggingTests(unittest.TestCase):
    def test_missing_final_bindings_still_fail_before_task_io(self):
        with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),self.assertRaisesRegex(ValueError,'no task IO'):
            future.execute('final-pair')
        self.assertIsNone(future.FINAL_SUPERVISOR)

    def test_default_does_not_read_task_files(self):
        with patch.object(Path,'read_bytes',side_effect=AssertionError('read')),redirect_stdout(io.StringIO()) as output:
            self.assertEqual(future.main([]),0)
        self.assertTrue(json.loads(output.getvalue())['prepared_only'])

    def test_actual_pre_dispatch_capture_and_physical_record_reference_are_connected(self):
        tree=ast.parse(Path(future.__file__).read_bytes());saves=[]
        for node in ast.walk(tree):
            if isinstance(node,ast.Call) and isinstance(node.func,ast.Name) and node.func.id=='save' and len(node.args)>1:
                saves.append(node)
        binding=next(n for n in saves if isinstance(n.args[0],ast.Name) and n.args[0].id=='cgroup_path')
        pairs={k.value:v for k,v in zip(binding.args[1].keys,binding.args[1].values) if isinstance(k,ast.Constant)}
        self.assertEqual(ast.literal_eval(pairs['schema']),'d4-normal-service-original-cgroup-binding/v1')
        self.assertTrue({'handle','process','proc_cgroup_raw','proc_cgroup_sha256','relative_path','absolute_path','original_startup_inspect',
            'original_live_cgroup_observation','captured_before_shutdown_dispatch'}<=set(pairs))
        self.assertEqual(ast.literal_eval(pairs['captured_before_shutdown_dispatch']),True)
        dispatch=next(n for n in saves if isinstance(n.args[0],ast.BinOp) and isinstance(n.args[0].right,ast.BinOp)
            and isinstance(n.args[0].right.right,ast.Constant) and n.args[0].right.right.value=='-shutdown-dispatch.json')
        physical=next(n for n in saves if isinstance(n.args[0],ast.BinOp) and isinstance(n.args[0].right,ast.BinOp)
            and isinstance(n.args[0].right.right,ast.Constant) and n.args[0].right.right.value=='-physical-stop.json')
        self.assertLess(binding.lineno,dispatch.lineno);self.assertLess(dispatch.lineno,physical.lineno)
        keys=[k.value for k in physical.args[1].keys]
        reference=physical.args[1].values[keys.index('original_cgroup_binding')]
        self.assertEqual(ast.dump(reference),ast.dump(ast.parse("record['cgroup_reference']",mode='eval').body))

if __name__=='__main__':unittest.main(verbosity=2)
