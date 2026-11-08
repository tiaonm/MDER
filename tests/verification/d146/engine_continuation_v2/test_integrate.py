"""E21集成正负例：原纯工程方法只另绑准确版本/父安装位置，旧用例原字节不变。"""
import ast
import hashlib
import importlib.util
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
SOURCE = ROOT / 'tests/verification/d146/engine_continuation_v1/test_integrate.py'
raw = SOURCE.read_bytes()
if hashlib.sha256(raw).hexdigest() != '9a575705b1358050d136483fa0ecf9bc7f88babc1acc509bb11ae898156064d7':
    raise ValueError('E21_INTEGRATE_TEST_SOURCE_CHANGED')
tree = ast.parse(raw)
replacements = {'e0020-i3': 'e0021-i3', 'e0020-i3-compat13': 'e0021-i3-compat13',
    'e0020-i3-compat14': 'e0021-i3-compat14', 'e0019-i3': 'e0020-i3', 416: 422,
    'e0020_parameter_identity_rc1': 'e0021_metadata_values_rc1',
    '/primary/candidate-install.json': '/engine-continuation-e0020/primary/candidate-install.json'}
class Bind(ast.NodeTransformer):
    def visit_ImportFrom(self, node):
        if node.module == 'verification.d146.engine_continuation_v1':
            node.module = 'verification.d146.engine_continuation_v2'
        return node
    def visit_Constant(self, node):
        if type(node.value) in (str, int) and node.value in replacements:
            return ast.copy_location(ast.Constant(replacements[node.value]), node)
        return node
tree = Bind().visit(tree)
spec = importlib.util.spec_from_file_location('_e21_integrate_fixture', SOURCE)
fixture = importlib.util.module_from_spec(spec)
exec(compile(ast.fix_missing_locations(tree), str(SOURCE), 'exec'), fixture.__dict__)


class MappingTests(fixture.MappingTests):
    pass


class PreflightTests(fixture.PreflightTests):
    def setUp(self):
        # 新薄层显式公开原ZIP消费者，替身仍指向旧fixture同一个计数/范围门。
        super().setUp()
        self.composer.increment = self.composer._impl._impl._increment

    def test_main_task_inputs_keeps_every_author_member_and_all_seven_API_dependencies(self):
        """仅用临时良性替身走真实main；没有未来E包，也不碰真实registry或组成目录。"""
        q, runner = fixture.q, fixture.runner
        # 原fixture只写dict/原字节；main还写profile列表，按同一规范编码后交原写入器。
        self.base.put = lambda path, value: self.write(path.relative_to(self.root).as_posix(),
            self.resource.encoded(value))
        candidates = {}
        for role, (revision, pack) in runner.ROLES.items():
            candidates[role] = {**self.parent, 'revision': revision, 'rule_pack': pack,
                'composition_path': 'benign/' + role}
        self.composer.compose_roles = lambda *a, **kw: {
            role: {'candidate': row} for role, row in candidates.items()}
        self.composer.profile_proposals = lambda rows: [{'fixture_role': role} for role in rows]
        registrations = []
        self.composer.register = lambda root, row, **kw: registrations.append(row['revision'])
        self.write('config/security-native-candidates.json', {'schema': 'security-native-candidates/1',
            'candidates': {row['revision']: row for row in candidates.values()}})
        for name in (runner.HOME_REL + '/actual-binding.json',
                     runner.HOME_REL + '/run-20261108-031526-e86651/result.json',
                     runner.HOME_REL + '/engine-continuation-e0020/readback-20261108-031526-01/resource-verification.json'):
            self.write(name, {'benign_metadata_only': True})
        contract = {key: self.write('benign/' + key + '.json', {'identity': key}) for key in (
            'parent_composition_ref', 'requirements_ref', 'dataset_ref', 'rules_ref', 'models_ref',
            'legacy_comparator_ref', 'semantic_implementation_ref')}
        contract_ref = self.write('benign/contract.json', contract)
        mapper = SimpleNamespace(contract_reference=lambda root: contract_ref,
            load_contract=lambda root, row: (contract, None))
        with patch.object(self.resource, 'private_module', return_value=mapper), \
             patch.object(runner, 'make_coordinator', return_value=SimpleNamespace(count=lambda: 69)):
            result = q.main(self.manifest_sha, self.archive_sha, root=self.root)
        task = fixture.json.loads((self.root / runner.STORE_REL / 'task-inputs.json').read_bytes())
        self.assertEqual(task['schema'], 'd146-e21-task-inputs/1')
        self.assertEqual(task['method_refs'], result['method_refs'])
        self.assertEqual(set(registrations), {row['revision'] for row in candidates.values()})
        self.assertEqual(task['shared_Docker_spent'], 69)
        self.assertFalse(task['budget_reset'])
        for row in contract.values(): self.assertIn(row, task['refs'])
        author_ref = {key: self.author['members'][0][key] for key in ('path', 'bytes', 'sha256')}
        self.assertIn(author_ref, task['refs'])
        self.assertEqual((task['new_native_calls'], task['new_Docker_calls']), (0, 0))


if __name__ == '__main__': unittest.main()
