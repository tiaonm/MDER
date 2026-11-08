"""具名续跑入口的纯契约用例；所有绑定/任务/容器回读均为临时目录或替身。"""
from contextlib import ExitStack
from copy import deepcopy
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location('d140_rearm_entry_unit', ROOT / 'tools/standalone_rearm_v1/d140_entry.py')
entry = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(entry)


class RearmContracts(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='d140-rearm-unit-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.stack = ExitStack(); self.addCleanup(self.stack.close)
        self.plan_path = self.root / entry.PLAN_PATH
        self.scope = {'budget': {'file_deadline_ms': 5000, 'host_minimum_bytes': 4294967296}, 'synthetic': True}
        self.scope_sha = entry.digest(entry.encoded(self.scope))
        self.request = {'id': 'st-synthetic', 'scope_sha256': self.scope_sha, 'plan_sha256': self.scope_sha}
        self.signature = {'name': 'synthetic-js', 'approved_scope_sha256': self.scope_sha, 'synthetic': True}
        old = self.save('runtime/d140/rearm-20261107-01/original.cmd', b'original synthetic cmd\n')
        self.stack.enter_context(patch.object(entry, 'ORIGINAL_ENTRY_SHA256', old['sha256']))
        member = self.save('synthetic/member.py', b'constant = 1\n')
        self.binding = {'version': '0.35.0rc2', 'files': [{**old, 'path': entry.LAUNCHER_PATH}, member], 'inputs': []}
        binding = self.save(entry.BINDING_PATH, self.binding)
        self.stack.enter_context(patch.object(entry, 'BINDING_SHA256', binding['sha256']))
        wrapper = self.save(entry.WRAPPER_PATH, b'author wrapper fixture only\n')
        self.stack.enter_context(patch.object(entry, '__file__', str(self.root / entry.WRAPPER_PATH)))
        closure = self.save('runtime/d140/rearm-20261107-01/closure.json',
                            {'released': True, 'capture_complete': False, 'execution_accepted': False})
        request = self.save(entry.SKIPPED_DIRECTORY + '/request.json', self.request)
        signature = self.save(entry.SKIPPED_DIRECTORY + '/project-signature.json', self.signature)
        self.launcher_mask = b'@echo off\nrem one exact plan\n' + b'0' * 64 + b'\n'
        self.plan = {'schema': 'd140-explicit-rearm/1', 'original_binding': binding,
                     'original_entry_backup': old, 'wrapper_ref': wrapper,
                     'launcher_masked_sha256': entry.digest(self.launcher_mask), 'closure_ref': closure,
                     'skipped_project': {'directory': entry.SKIPPED_DIRECTORY, 'request_ref': request,
                         'signature_ref': signature, 'task_id': self.request['id'], 'scope_sha256': self.scope_sha}}
        self.rebind()

    def save(self, relative, value):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = value if type(value) is bytes else entry.encoded(value)
        path.write_bytes(raw)
        return {'path': relative, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}

    def rebind(self):
        reference = self.save(entry.PLAN_PATH, self.plan)
        self.plan_sha = reference['sha256']
        self.save(entry.LAUNCHER_PATH, self.launcher_mask.replace(b'0' * 64, self.plan_sha.encode('ascii')))

    def verify(self):
        return entry.verify_plan(self.root, self.plan_path, self.plan_sha)

    def fake_runtime(self, *, held=True):
        class Held(ValueError):
            def __init__(self, directory):
                self.directory = directory
        module = SimpleNamespace(PriorProjectHeld=Held, release_proof=Mock(return_value={'released': True}),
                                 project_signature=Mock(return_value=deepcopy(self.signature)))
        self.held = Held(self.root / entry.SKIPPED_DIRECTORY)
        self.prior = Mock(side_effect=self.held) if held else Mock(return_value={'passed': True, 'reused': True})
        module.prior_project = self.prior
        runner = SimpleNamespace(core=Mock(return_value=(module, deepcopy(self.scope))))
        acceptance = SimpleNamespace(verify_binding=Mock())
        def main():
            acceptance.verify_binding()
            loaded, scope = runner.core(self.root / 'runtime/d140/models/evaluation-scope.json', deadline=123)
            return loaded.prior_project({'name': 'synthetic-js'}, scope, {'synthetic': True})
        acceptance.main = Mock(side_effect=main)
        self.stack.enter_context(patch.object(entry, 'runtime', return_value=(acceptance, runner)))
        return acceptance, runner, module

    def test_exact_frozen_plan_is_accepted_without_running_runtime(self):
        with patch.object(entry, 'runtime') as runtime:
            self.assertEqual(self.verify(), self.plan)
            runtime.assert_not_called()

    def test_only_exact_plan_location_is_allowed(self):
        other = self.root / 'runtime/d140/other-plan.json'; other.write_bytes(self.plan_path.read_bytes())
        with self.assertRaisesRegex(ValueError, 'PLAN_LOCATION'):
            entry.verify_plan(self.root, other, self.plan_sha)

    def test_changed_plan_digest_is_rejected(self):
        self.plan_path.write_bytes(self.plan_path.read_bytes() + b' ')
        with self.assertRaisesRegex(ValueError, 'PLAN_CHANGED'):
            self.verify()

    def test_changed_frozen_member_is_rejected(self):
        self.save('synthetic/member.py', b'changed\n')
        with self.assertRaisesRegex(ValueError, 'REFERENCE_CHANGED'):
            self.verify()

    def test_changed_original_binding_identity_is_rejected(self):
        self.plan['original_binding']['sha256'] = 'a' * 64; self.rebind()
        with self.assertRaisesRegex(ValueError, 'ORIGINAL_BINDING'):
            self.verify()

    def test_launcher_only_digest_slot_can_change(self):
        path = self.root / entry.LAUNCHER_PATH; path.write_bytes(path.read_bytes() + b'changed\n')
        with self.assertRaisesRegex(ValueError, 'LAUNCHER_CHANGED'):
            self.verify()

    def test_duplicate_launcher_digest_slot_is_rejected(self):
        path = self.root / entry.LAUNCHER_PATH; path.write_bytes(path.read_bytes() + self.plan_sha.encode('ascii'))
        with self.assertRaisesRegex(ValueError, 'DIGEST_SLOT'):
            self.verify()

    def test_changed_wrapper_is_rejected(self):
        self.save(entry.WRAPPER_PATH, b'changed wrapper\n')
        with self.assertRaisesRegex(ValueError, 'REFERENCE_CHANGED'):
            self.verify()

    def test_closure_must_release_resources_not_grant_execution_success(self):
        for closure in ({'released': False, 'capture_complete': False, 'execution_accepted': False},
                        {'released': True, 'capture_complete': True, 'execution_accepted': False},
                        {'released': True, 'capture_complete': False, 'execution_accepted': True},
                        {'released': 1, 'capture_complete': False, 'execution_accepted': False}):
            with self.subTest(closure=closure):
                self.plan['closure_ref'] = self.save('runtime/d140/rearm-20261107-01/closure.json', closure)
                self.rebind()
                with self.assertRaisesRegex(ValueError, 'CLOSURE_NOT_RELEASE_ONLY'):
                    self.verify()

    def test_other_skipped_directory_is_rejected(self):
        self.plan['skipped_project']['directory'] = 'runtime/d140/models/other'; self.rebind()
        with self.assertRaisesRegex(ValueError, 'SKIPPED_DIRECTORY'):
            self.verify()

    def test_task_scope_signature_mismatch_is_rejected(self):
        self.plan['skipped_project']['task_id'] = 'st-other'; self.rebind()
        with self.assertRaisesRegex(ValueError, 'SKIPPED_IDENTITY'):
            self.verify()

    def test_completed_execution_cannot_be_marked_skippable(self):
        self.save(entry.SKIPPED_DIRECTORY + '/execution-result.json', {'passed': True})
        with self.assertRaisesRegex(ValueError, 'SKIPPED_EXECUTION_EXISTS'):
            self.verify()

    def test_reference_path_cannot_escape_root(self):
        self.plan['wrapper_ref']['path'] = '../outside.py'; self.rebind()
        with self.assertRaises(ValueError):
            self.verify()

    def test_exact_released_held_project_can_be_dispatched_again_once(self):
        acceptance, _, module = self.fake_runtime()
        self.assertIsNone(entry.run(self.root, self.plan_path, self.plan_sha))
        module.release_proof.assert_called_once()
        self.assertTrue((self.plan_path.parent / 'consumed.json').is_file())
        self.assertEqual(acceptance.main.call_count, 1)

    def test_one_shot_marker_prevents_second_main_dispatch(self):
        acceptance, _, _ = self.fake_runtime()
        entry.run(self.root, self.plan_path, self.plan_sha)
        with self.assertRaises(FileExistsError):
            entry.run(self.root, self.plan_path, self.plan_sha)
        self.assertEqual(acceptance.main.call_count, 1)

    def test_original_passed_python_result_is_not_skipped_or_rebuilt(self):
        _, _, _ = self.fake_runtime(held=False)
        result = entry.run(self.root, self.plan_path, self.plan_sha)
        self.assertEqual(result, {'passed': True, 'reused': True})
        self.prior.assert_called_once()

    def test_other_held_project_stays_held(self):
        _, _, module = self.fake_runtime()
        self.held.directory = self.root / 'runtime/d140/models/another-project'
        with self.assertRaises(module.PriorProjectHeld):
            entry.run(self.root, self.plan_path, self.plan_sha)
        module.release_proof.assert_not_called()

    def test_fresh_unknown_release_stays_held(self):
        _, _, module = self.fake_runtime(); module.release_proof.return_value = {'released': False}
        with self.assertRaises(module.PriorProjectHeld):
            entry.run(self.root, self.plan_path, self.plan_sha)

    def test_current_signature_difference_stays_held(self):
        _, _, module = self.fake_runtime(); module.project_signature.return_value = {'changed': True}
        with self.assertRaises(module.PriorProjectHeld):
            entry.run(self.root, self.plan_path, self.plan_sha)

    def test_current_scope_difference_stays_held(self):
        _, runner, module = self.fake_runtime()
        runner.core.return_value = (module, {'changed': True})
        with self.assertRaises(module.PriorProjectHeld):
            entry.run(self.root, self.plan_path, self.plan_sha)

    def test_patches_are_removed_after_main_returns(self):
        acceptance, runner, module = self.fake_runtime(held=False)
        original_core, original_verify = runner.core, acceptance.verify_binding
        entry.run(self.root, self.plan_path, self.plan_sha)
        self.assertIs(runner.core, original_core)
        self.assertIs(acceptance.verify_binding, original_verify)


if __name__ == '__main__':
    unittest.main()
