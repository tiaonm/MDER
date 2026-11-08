"""E21准备器纯例：实核旧scope元数据，不读独立源码或派发任务。"""
from copy import deepcopy
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest

ROOT = Path(__file__).resolve().parents[4]
sys.path[:0] = [str(ROOT), str(ROOT / 'src'), str(ROOT / 'tests')]
from verification.d146.engine_continuation_v2 import prepare, runner as q


class PreparationTests(unittest.TestCase):
    def test_private_producer_and_execution_HOME_are_distinct(self):
        _, previous, producer, base = prepare.load_base(ROOT)
        for module in (previous, producer, base):
            self.assertEqual(module.HOME, ROOT / q.STORE_REL)
            self.assertEqual(module.VERSION, '0.36.0rc6')
            self.assertEqual(module.ROLES, q.ROLES)
        self.assertEqual(q.make_coordinator(ROOT).HOME, ROOT / 'runtime/d146/r3')

    def test_E20_scopes_rebind_without_source_or_case_changes(self):
        _, previous, _, base = prepare.load_base(ROOT)
        methods = {role: {'path': role + '.json', 'bytes': 0, 'sha256': '0' * 64} for role in q.ROLES}
        counts = {}
        for name, old in prepare.OLD_GROUPS.items():
            path = ROOT / prepare.PARENT_STORE / old / 'evaluation-scope.json'
            before = path.read_bytes(); original = json.loads(before)
            rebound = previous.rebind(base, path, methods, name if name.startswith('compat') else 'primary')
            self.assertEqual(rebound['projects'], original['projects'])
            self.assertEqual(rebound['expected_case_count'], original['expected_case_count'])
            self.assertEqual(rebound['version'], q.VERSION)
            self.assertEqual(path.read_bytes(), before)
            counts[name] = rebound['expected_case_count']
        self.assertEqual(counts, {'targeted': 20, 'e0020-models': 9, 'e0019-models': 10,
            'e0018-models': 8, 'e0017-models': 12, 'e0016-models': 25,
            'compat15': 12, 'compat14': 28, 'compat13': 20, 'independent': 20})

    def test_four_methods_cannot_accept_old_E20_identity(self):
        resource = q.resource_module(ROOT)
        with tempfile.TemporaryDirectory(dir=ROOT / 'runtime') as temp:
            root = Path(temp); methods = {}
            for role, pair in q.ROLES.items():
                path = root / (role + '.json'); path.write_bytes(resource.encoded({'revision': pair[0], 'rule_pack': pair[1]}))
                methods[role] = resource.reference(root, path)
            self.assertEqual(prepare.method_inputs(root, methods, resource), methods)
            with self.assertRaisesRegex(ValueError, 'METHOD_ROLES'):
                prepare.method_inputs(root, {'primary': methods['primary']}, resource)
            path = root / 'primary.json'; path.write_bytes(resource.encoded({'revision': 'e0020-i3', 'rule_pack': q.PACK}))
            methods['primary'] = resource.reference(root, path)
            with self.assertRaisesRegex(ValueError, 'METHOD_IDENTITY'):
                prepare.method_inputs(root, methods, resource)

    def test_unused_seal_keeps_exact_old_oracle_and_blocks_dispatched_run(self):
        resource = q.resource_module(ROOT)
        with tempfile.TemporaryDirectory(dir=ROOT / 'runtime') as temp:
            root = Path(temp)
            def write(path, value):
                path = Path(path); path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(resource.encoded(value))
            def ref(path): return resource.reference(root, path)
            oracle = root / 'oracle.json'; materials = root / 'materials.json'; old = root / 'prior-seal.json'
            write(oracle, {'must_not_be_read': True}); write(materials, {'must_not_be_read': True})
            write(old, {'oracle_proposal_ref': ref(oracle)})
            for stamp in ('20261108-023048-6026f7', '20261108-024109-f4d9ab', '20261108-031526-e86651'):
                write(root / q.HOME_REL / ('run-' + stamp) / 'result.json', {'phases': []})
            def document(path):
                self.assertNotIn(Path(path), (oracle, materials))
                return json.loads(Path(path).read_bytes())
            base = SimpleNamespace(document=document, ref=ref, checked=lambda row: resource.checked_ref(root, row), put=write)
            scope = {'final_seal_ref': ref(old), 'materials_ref': ref(materials), 'projects': [{'same': True}], 'expected_case_count': 20}
            original = deepcopy(scope); methods = {'primary': {'path': 'method.json', 'bytes': 0, 'sha256': '0' * 64}}
            returned = prepare.independent_seal(root, base, scope, methods, {'path': 'manifest.json', 'bytes': 0, 'sha256': '0' * 64})
            seal = json.loads((root / returned['final_seal_ref']['path']).read_bytes())
            self.assertEqual(seal['schema'], 'd146-e21-unused-holdout-seal/1')
            self.assertEqual(seal['prior_unused_seal_ref'], original['final_seal_ref'])
            self.assertEqual(seal['oracle_proposal_ref'], ref(oracle))
            self.assertEqual(len(seal['prior_R3_result_refs']), 3)
            self.assertFalse(seal['new_engine_outputs_read']); self.assertEqual(scope['projects'], original['projects'])
            write(root / q.HOME_REL / 'run-20261108-040000-abcdef/result.json', {'phases': [{'id': 'independent'}]})
            with self.assertRaisesRegex(ValueError, 'HOLDOUT_ALREADY_EXECUTED'):
                prepare.independent_seal(root, base, scope, methods, seal['engine_manifest_ref'])


if __name__ == '__main__': unittest.main()
