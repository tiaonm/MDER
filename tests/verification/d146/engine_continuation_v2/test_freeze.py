"""E21冻结纯工程用例：唯一入口、闭包和历史叶的读取语义，不调用实际main。"""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from verification.d146.engine_continuation_v2 import freeze, runner as q

ROOT = Path(__file__).resolve().parents[4]


class FreezeTests(unittest.TestCase):
    def test_parent_freezer_source_is_pinned_and_in_private_instance(self):
        raw = (ROOT / freeze.SOURCE[0]).read_bytes(); private = freeze.private_implementation()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), freeze.SOURCE[1])
        self.assertIs(private.runner, q)
        self.assertEqual((ROOT / freeze.SOURCE[0]).read_bytes(), raw)

    def test_only_original_v1_CMD_becomes_v2_and_no_new_launcher_created(self):
        masked = b'"tests\\verification\\d146\\engine_continuation_v1\\runner.py" --binding-sha256 ' + b'0' * 64
        raw = masked.replace(b'0' * 64, q.PRIOR_RESOURCE[1].encode())
        before = {'launcher_masked_sha256': hashlib.sha256(masked).hexdigest()}
        after = freeze.launcher_template(raw, before)
        self.assertIn(b'engine_continuation_v2', after)
        self.assertEqual(after.count(b'0' * 64), 1)
        self.assertNotIn(b'engine_continuation_v1', after)

    def test_wrong_old_path_or_changed_mask_are_rejected(self):
        raw = b'tests\\verification\\d146\\resource_resume_v1\\runner.py ' + q.PRIOR_RESOURCE[1].encode()
        with self.assertRaisesRegex(ValueError, 'LAUNCHER_SLOT'):
            freeze.launcher_template(raw, {'launcher_masked_sha256': '0' * 64})
        valid = b'tests\\verification\\d146\\engine_continuation_v1\\runner.py ' + q.PRIOR_RESOURCE[1].encode()
        with self.assertRaisesRegex(ValueError, 'LAUNCHER_PARENT_CHANGED'):
            freeze.launcher_template(valid, {'launcher_masked_sha256': '0' * 64})

    def test_external_semantic_implementation_in_seven_API_refs_is_closed(self):
        resource = q.resource_module(); mapper = resource.private_module(ROOT, *q.MAPPING_SOURCE)
        row = mapper.contract_reference(ROOT); contract, _ = mapper.load_contract(ROOT, row)
        inputs = {}; freeze.closed_inputs(ROOT, [row, contract], inputs, resource)
        self.assertEqual(len(inputs), 8)
        self.assertEqual(inputs[contract['semantic_implementation_ref']['path']], contract['semantic_implementation_ref'])

    def temporary(self):
        value = tempfile.TemporaryDirectory(dir=ROOT / 'runtime'); self.addCleanup(value.cleanup)
        root = Path(value.name).resolve(); self.assertTrue(root.is_relative_to(ROOT / 'runtime'))
        return root, q.resource_module()

    def test_current_store_task_inputs_closes_actual_author_member(self):
        root, resource = self.temporary()
        member = root / 'handoff/benign.py'; member.parent.mkdir(); member.write_bytes(b'benign = True\n')
        original = resource.reference(root, member)
        task = root / q.STORE_REL / 'task-inputs.json'; task.parent.mkdir(parents=True)
        task.write_bytes(resource.encoded({'refs': [original]})); task_ref = resource.reference(root, task)
        inputs = {}; freeze.closed_inputs(root, [{'task_inputs_ref': task_ref}], inputs, resource)
        self.assertEqual(inputs[original['path']], original)

    def test_old_binding_and_historical_description_are_leaves(self):
        root, resource = self.temporary()
        # 历史JSON内部是旧路径描述，不是本轮应存在/应保持旧字节的当前输入。
        old = root / 'runtime/d146/r3/engine-continuation-e0020/actual-binding.json'; old.parent.mkdir(parents=True)
        old.write_bytes(resource.encoded({'historical_description': {'path': 'not-current.py', 'bytes': 7, 'sha256': '0' * 64}}))
        ref = resource.reference(root, old); inputs = {}; freeze.closed_inputs(root, [ref], inputs, resource)
        self.assertEqual(inputs, {ref['path']: ref})

    def test_two_identities_for_same_current_input_are_rejected(self):
        root, resource = self.temporary(); path = root / 'benign.bin'; path.write_bytes(b'benign')
        ref = resource.reference(root, path); changed = {**ref, 'sha256': '0' * 64}
        with self.assertRaisesRegex(ValueError, 'MIXED_INPUT_IDENTITY'):
            freeze.closed_inputs(root, [changed, ref], {}, resource)

    def test_new_current_tool_directories_are_selected_for_binding(self):
        private = freeze.private_implementation(); constants = repr(private.main.__code__.co_consts)
        self.assertIn('tests/verification/d146/engine_continuation_v2', constants)
        self.assertIn('tools/native_i3_followup_v5', constants)
        self.assertNotIn('tests/verification/d146/engine_continuation_v1', constants)


if __name__ == '__main__': unittest.main()
