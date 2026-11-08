"""第二次资源阻断续跑的纯契约验收；假绑定、临时文件及假main，不启动任何分析。"""
from copy import deepcopy
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]


def module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    value = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(value)
    return value


entry = module('d140_rearm_v2_unit', ROOT / 'tools/standalone_rearm_v2/d140_entry.py')
base = module('d140_rearm_v1_fixture', ROOT / 'tests/verification/d140_rearm/test_entry.py')


class RearmV2Contracts(unittest.TestCase):
    def setUp(self):
        self.fixture = base.RearmContracts()
        self.fixture.setUp(); self.addCleanup(self.fixture.doCleanups)
        f = self.fixture
        self.root, self.plan = f.root, deepcopy(f.plan)
        self.plan_path = self.root / entry.PLAN_PATH
        self.previous_marker = {'schema': 'd140-explicit-rearm-consumed/1',
            'plan_sha256': entry.PREVIOUS_PLAN_SHA256, 'automatic_retry': False, 'execution_accepted': False}
        self.previous_result = {'status': 'blocked_resource', 'stages': [],
            'Docker_commands_D140_cumulative': 20, 'passed': False, 'resources_released': True}
        self.plan['previous_attempt_ref'] = f.save(entry.PREVIOUS_ATTEMPT_PATH, self.previous_marker)
        self.plan['previous_result_ref'] = f.save(entry.PREVIOUS_RESULT_PATH, self.previous_result)
        self.plan['wrapper_ref'] = f.save(entry.V1_PATH, (ROOT / entry.V1_PATH).read_bytes())
        self.plan['entry_wrapper_ref'] = f.save(entry.WRAPPER_PATH, (ROOT / entry.WRAPPER_PATH).read_bytes())
        self.addCleanup(patch.stopall)
        patch.object(entry, '__file__', str(self.root / entry.WRAPPER_PATH)).start()
        self.original_loader = entry._load_v1
        self.runtime = SimpleNamespace(verify_binding=Mock(), main=Mock(return_value=0))
        self.runner = SimpleNamespace(core=Mock())
        def configured_loader(root):
            v1 = self.original_loader(root)
            # 只为纯用例绑定良性假文件，不改产品准确绑定常量或实际计划。
            v1.BINDING_SHA256 = self.plan['original_binding']['sha256']
            v1.ORIGINAL_ENTRY_SHA256 = self.plan['original_entry_backup']['sha256']
            v1.runtime = Mock(return_value=(self.runtime, self.runner))
            return v1
        patch.object(entry, '_load_v1', side_effect=configured_loader).start()
        self.rebind()

    def rebind(self):
        reference = self.fixture.save(entry.PLAN_PATH, self.plan)
        self.sha = reference['sha256']
        self.fixture.save(base.entry.LAUNCHER_PATH,
                          self.fixture.launcher_mask.replace(b'0' * 64, self.sha.encode('ascii')))

    def verify(self):
        return entry.verify_plan(self.root, self.plan_path, self.sha)

    def test_approved_v1_identity_and_precise_js_selection_are_retained(self):
        v1 = self.original_loader(self.root)
        self.assertEqual(v1.SKIPPED_DIRECTORY, base.entry.SKIPPED_DIRECTORY)
        self.assertEqual(v1.BINDING_SHA256, 'f78e0cdcb9252ce231298612c899c70b618ac65d31a53c40cb98e2211a66f120')
        self.assertEqual(self.verify(), self.plan)
        self.runtime.main.assert_not_called()

    def test_changed_v1_cannot_be_loaded(self):
        self.fixture.save(entry.V1_PATH, b'changed loader\n')
        with self.assertRaisesRegex(ValueError, 'V1_CHANGED'):
            self.original_loader(self.root)

    def test_only_second_precise_plan_location_is_allowed(self):
        with self.assertRaisesRegex(ValueError, 'PLAN_LOCATION'):
            entry.verify_plan(self.root, self.root / base.entry.PLAN_PATH, self.sha)

    def test_v2_self_bytes_are_bound_separately_from_v1(self):
        self.fixture.save(entry.WRAPPER_PATH, b'changed v2\n')
        with self.assertRaisesRegex(ValueError, 'REFERENCE_CHANGED'):
            self.verify()

    def test_v2_self_ref_cannot_point_at_original_wrapper(self):
        self.plan['entry_wrapper_ref'] = self.plan['wrapper_ref']; self.rebind()
        with self.assertRaisesRegex(ValueError, 'V2_WRAPPER_LOCATION'):
            self.verify()

    def test_previous_attempt_path_cannot_be_substituted(self):
        self.plan['previous_attempt_ref'] = self.fixture.save('runtime/d140/other-consumed.json', self.previous_marker)
        self.rebind()
        with self.assertRaisesRegex(ValueError, 'PREVIOUS_ATTEMPT_PATH'):
            self.verify()

    def test_previous_attempt_requires_exact_consumed_plan_identity(self):
        self.previous_marker['plan_sha256'] = 'a' * 64
        self.plan['previous_attempt_ref'] = self.fixture.save(entry.PREVIOUS_ATTEMPT_PATH, self.previous_marker)
        self.rebind()
        with self.assertRaisesRegex(ValueError, 'V2_PREVIOUS_ATTEMPT'):
            self.verify()

    def test_previous_result_path_cannot_be_substituted(self):
        self.plan['previous_result_ref'] = self.fixture.save('runtime/d140/other-result.json', self.previous_result)
        self.rebind()
        with self.assertRaisesRegex(ValueError, 'PREVIOUS_RESULT_PATH'):
            self.verify()

    def test_changed_previous_result_bytes_are_rejected(self):
        self.fixture.save(entry.PREVIOUS_RESULT_PATH, {**self.previous_result, 'status': 'failed'})
        with self.assertRaisesRegex(ValueError, 'REFERENCE_CHANGED'):
            self.verify()

    def test_previous_result_must_be_resource_only_not_executed_or_successful(self):
        changes = ({'status': 'failed'}, {'stages': [{'phase': 'models'}]},
                   {'Docker_commands_D140_cumulative': 21}, {'Docker_commands_D140_cumulative': True},
                   {'passed': True}, {'resources_released': False})
        for change in changes:
            with self.subTest(change=change):
                self.plan['previous_result_ref'] = self.fixture.save(entry.PREVIOUS_RESULT_PATH,
                    {**self.previous_result, **change})
                self.rebind()
                with self.assertRaisesRegex(ValueError, 'PREVIOUS_NOT_RESOURCE_ONLY'):
                    self.verify()

    def test_root_cmd_still_uses_single_masked_plan_sha_slot(self):
        path = self.root / base.entry.LAUNCHER_PATH
        path.write_bytes(path.read_bytes() + self.sha.encode('ascii'))
        with self.assertRaisesRegex(ValueError, 'DIGEST_SLOT'):
            self.verify()

    def test_verify_does_not_consume_any_authorization(self):
        old = (self.root / entry.PREVIOUS_ATTEMPT_PATH).read_bytes()
        self.verify()
        self.assertFalse((self.plan_path.parent / 'consumed.json').exists())
        self.assertEqual((self.root / entry.PREVIOUS_ATTEMPT_PATH).read_bytes(), old)

    def test_run_delegates_v1_and_consumes_only_second_marker(self):
        old = (self.root / entry.PREVIOUS_ATTEMPT_PATH).read_bytes()
        self.assertEqual(entry.run(self.root, self.plan_path, self.sha), 0)
        self.assertTrue((self.plan_path.parent / 'consumed.json').is_file())
        self.assertEqual((self.root / entry.PREVIOUS_ATTEMPT_PATH).read_bytes(), old)
        self.runtime.main.assert_called_once()

    def test_second_plan_is_one_shot_without_removing_first_marker(self):
        entry.run(self.root, self.plan_path, self.sha)
        with self.assertRaises(FileExistsError):
            entry.run(self.root, self.plan_path, self.sha)
        self.runtime.main.assert_called_once()


if __name__ == '__main__':
    unittest.main()
