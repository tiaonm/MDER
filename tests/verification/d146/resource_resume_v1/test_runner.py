"""资源接续纯工程正负例：只用临时良性材料，不派发原生任务或Docker。"""
from copy import deepcopy
import hashlib
import json
import re
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from verification.d146.resource_resume_v1 import freeze, runner as q


ROOT = Path(__file__).resolve().parents[4]


class ReleaseBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=ROOT / 'runtime')
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.home = self.root / q.HOME_REL; self.home.mkdir(parents=True)
        self.approved = set()
        for index in range(1, 6):
            p = self.root / q.STARTUP_REL / ('%02d.intent.json' % index)
            p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(b'{}'); self.approved.add(p)
        self.utility = SimpleNamespace(__file__=str(ROOT / q.UTILITY[0]), HOME=self.home)
        self.raw = (ROOT / q.UTILITY[0]).read_bytes()
        self.consumer = q.release_verifier(self.utility, self.raw, lambda: set(self.approved))

    def core(self, released=True, helper_ok=True):
        def helpers(*args, **kwargs):
            if not helper_ok: raise ValueError('HELPER_NOT_EXITED')
        return SimpleNamespace(strict_json=lambda b: json.loads(b), read=lambda p: Path(p).read_bytes(),
                               release_proof=lambda *args: {'released': released}, validate_helpers=helpers)

    def native(self):
        directory = self.home / 'run-native-targeted-test/projects/demo'
        directory.mkdir(parents=True)
        (directory / 'request.json').write_bytes(b'{"id":"benign"}')
        (directory / 'launch-intent.json').write_bytes(b'{}')
        management = directory / 'management'; management.mkdir()
        (management / 'child.intent.json').write_bytes(b'{}')
        return directory

    def test_exact_five_startup_intents_join_only_final_set(self):
        self.assertTrue(self.consumer(self.core()))

    def test_unregistered_extra_intent_still_blocks(self):
        other = self.home / 'other/management/unknown.intent.json'; other.parent.mkdir(parents=True)
        other.write_bytes(b'{}')
        self.assertFalse(self.consumer(self.core()))

    def test_missing_one_of_approved_five_does_not_become_empty_success(self):
        next(iter(self.approved)).unlink()
        self.assertFalse(self.consumer(self.core()))

    def test_native_release_failure_is_not_overridden_by_admin_approval(self):
        self.native()
        self.assertFalse(self.consumer(self.core(released=False)))

    def test_native_and_admin_sets_must_both_close(self):
        self.native()
        self.assertTrue(self.consumer(self.core()))

    def test_health_unknown_helper_still_blocks(self):
        path = self.home / 'run-native-test/health/management/child.intent.json'
        path.parent.mkdir(parents=True); path.write_bytes(b'{}')
        self.assertFalse(self.consumer(self.core(helper_ok=False)))

    def test_admin_validation_failure_is_not_swallowed(self):
        def bad(): raise ValueError('RESOLUTION_CHANGED')
        consumer = q.release_verifier(self.utility, self.raw, bad)
        with self.assertRaisesRegex(ValueError, 'RESOLUTION_CHANGED'): consumer(self.core())

    def test_release_ast_anchor_change_is_rejected(self):
        with self.assertRaisesRegex(ValueError, 'RELEASE_AST_ANCHOR'):
            q.release_verifier(self.utility, self.raw.replace(b'known == {p', b'known != {p'), lambda: self.approved)


class BindingBoundaryTests(unittest.TestCase):
    def test_verifier_exact_three_identity_constants_only(self):
        parent = SimpleNamespace(__file__=str(ROOT / q.PARENT[0]))
        result = q.binding_verifier(parent, (ROOT / q.PARENT[0]).read_bytes())
        text = repr(result.__code__.co_consts)
        self.assertIn(q.BINDING_SCHEMA, text)
        self.assertIn('resource-continuation/actual-binding.json', text)
        self.assertIn('LAUNCHER_CHANGED', text)
        self.assertIn('API_CONTRACT_NOT_BOUND', text)
        self.assertIn('CARRY_REF_NOT_BOUND', text)
        self.assertIn('PLAN_NOT_BOUND', text)
        self.assertIn('PARENT_METHOD_NOT_BOUND', text)

    def test_verifier_missing_anchor_is_rejected(self):
        parent = SimpleNamespace(__file__='benign.py')
        raw = (ROOT / q.PARENT[0]).read_bytes().replace(b"'d146-r3-acceptance-binding/1'", b"'different/1'")
        with self.assertRaisesRegex(ValueError, 'VERIFIER_AST_ANCHOR'): q.binding_verifier(parent, raw)

    def test_transformed_verifier_still_rejects_changed_actual_launcher(self):
        # 只将上游资料消费者替换为良性fixture，直接执行原函数最终的真实CMD字节门。
        with tempfile.TemporaryDirectory(dir=ROOT / 'runtime') as temp:
            root = Path(temp); home = root / q.HOME_REL
            path = root / q.BINDING_REL; path.parent.mkdir(parents=True)
            command = root / 'Run-Semantic-Acceptance.cmd'; masked = b'benign --binding ' + b'0' * 64
            planref = {'path': q.HOME_REL + '/phase-plan.json', 'bytes': 2, 'sha256': '1' * 64}
            mappingref = {'path': 'mapping.json', 'bytes': 2, 'sha256': '2' * 64}
            parent_rows = [q.PARENT, ('old-parent.py', '3' * 64), ('utility.py', '4' * 64)]
            refs = [{'path': name, 'bytes': 0, 'sha256': digest} for name,digest in parent_rows]
            refs += [{'path':name,'bytes':0,'sha256':'5'*64} for name in
                     ('mapping.py',q.HOME_REL+'/carry-budget.json')]
            value = {'schema':q.BINDING_SCHEMA,'version':'0.36.0rc4','revision':'e0019-i3',
                'rule_pack':'e-development-mechanisms/0.2.4-rc1','files':refs,'inputs':[planref,mappingref],
                'phase_plan_ref':planref,'launcher_masked_sha256':hashlib.sha256(masked).hexdigest()}
            path.write_bytes(q.encoded(value)); expected=hashlib.sha256(path.read_bytes()).hexdigest()
            mapper=SimpleNamespace(contract_reference=lambda _:mappingref,load_contract=lambda *_:({},mappingref))
            p=SimpleNamespace(__file__=str(ROOT/q.PARENT[0]),re=re,hashlib=hashlib,require=q.require,
                VERSION=value['version'],REVISION=value['revision'],PACK=value['rule_pack'],PARENT=q.PARENT,
                MAPPING_PATH='mapping.py',validate_plan=lambda *_:{'phases':[],'api_mapping_contract_ref':mappingref},
                load_mapping=lambda _:mapper,verify_mapping_dependencies=lambda *_:None,validate_carry=lambda _: {})
            consume=q.binding_verifier(p,(ROOT/q.PARENT[0]).read_bytes())
            utility=SimpleNamespace(check_ref=lambda _:None,references=lambda _:[])
            r=SimpleNamespace(HOME=home,ROOT=root,sha=lambda p:hashlib.sha256(p.read_bytes()).hexdigest(),
                document=json.loads,utility=lambda:utility,read_ref=lambda _:b'{}')
            continuation=SimpleNamespace(PARENT=parent_rows[1]); original=SimpleNamespace(FROZEN={'utility':parent_rows[2]})
            command.write_bytes(masked.replace(b'0'*64,expected.encode()))
            self.assertEqual(consume(expected,r,continuation,original)[0],value)
            command.write_bytes(command.read_bytes()+b'changed')
            with self.assertRaisesRegex(ValueError,'LAUNCHER_CHANGED'):consume(expected,r,continuation,original)

    def test_launcher_changes_one_script_and_keeps_true_mask(self):
        raw = b'"tests\\verification\\d146\\r3\\runner.py" --binding-sha256 ' + q.PRIOR_BINDING[1].encode() + b'\r\n'
        prior = {'launcher_masked_sha256': hashlib.sha256(raw.replace(q.PRIOR_BINDING[1].encode(), b'0' * 64)).hexdigest()}
        actual = freeze.launcher_template(raw, prior, q)
        self.assertEqual(actual.count(b'0' * 64), 1)
        self.assertIn(b'tests\\verification\\d146\\resource_resume_v1\\runner.py', actual)
        self.assertNotIn(q.PRIOR_BINDING[1].encode(), actual)
        with self.assertRaisesRegex(ValueError, 'LAUNCHER_PARENT_CHANGED'):
            freeze.launcher_template(raw + b'rem changed\r\n', prior, q)

    def test_member_omission_and_duplicate_not_silently_coalesced(self):
        row = {'path': 'benign', 'bytes': 0, 'sha256': '0' * 64}
        with self.assertRaisesRegex(ValueError, 'DUPLICATE_MEMBER'):
            q.members({'files': [row, row], 'inputs': []})

    def test_actual_parent_sha_and_home_only_thin_loaded_no_engine(self):
        coordinator = q.make_coordinator(ROOT)
        self.assertEqual(coordinator.HOME, ROOT / q.HOME_REL)
        self.assertEqual(coordinator.prepare_parent.HOME, coordinator.HOME)
        self.assertEqual(coordinator.count(), 47)
        self.assertEqual(coordinator.utility().wall_spent(ROOT / q.HOME_REL / 'run-20990101-000000-abcdef'),
                         100.70200000004843 + 6.172000000020489 + 233)
        self.assertEqual(q.admin_wall_charge(ROOT), 233)


class AddonTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=ROOT / 'runtime'); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        def write(path, value):
            p = self.root / path; p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(q.encoded(value) if isinstance(value, dict) else value)
            return q.reference(self.root, p)
        self.write = write
        self.protected = write('benign-protected.bin', b'old preserved bytes')
        mask=b'"tests\\verification\\d146\\r3\\runner.py" --binding-sha256 '+b'0'*64+b'\r\n'
        self.prior_ref = write(q.PRIOR_BINDING[0], {'schema': 'd146-r3-acceptance-binding/1', 'files': [self.protected], 'inputs': [],
            'launcher_masked_sha256':hashlib.sha256(mask).hexdigest()})
        write('Run-Semantic-Acceptance.cmd',mask.replace(b'0'*64,self.prior_ref['sha256'].encode()))
        self.failed_ref = write(q.FAILED_REL + '/result.json', {'schema': 'd146-r3/1', 'binding_sha256': self.prior_ref['sha256'],
            'error': 'D145_PRIOR_RESOURCE_UNKNOWN', 'phases': [], 'resources_released': False, 'Docker_commands_D145_D146_cumulative': 47})
        self.wall_ref = write(q.FAILED_REL + '/wall-accounting.json', {'schema': 'd145-wall-accounting/1', 'seconds': 6.172000000020489})
        self.tool_refs = [write(name, b'benign tool') for name in q.REQUIRED_TOOLS]
        self.adapter_ref = next(x for x in self.tool_refs if x['path'] == q.ADAPTER_REL)
        self.resolution_ref = write(q.HOME_REL + '/resource-continuation/admin-resolution.json', {'schema': 'benign-resolution/1'})
        self.approved = []
        for i in range(1,6):
            self.approved.append(self.root / q.STARTUP_REL / ('%02d.intent.json' % i))
            write(self.approved[-1].relative_to(self.root).as_posix(), {'started_at': f'2026-11-07T00:00:0{i}+00:00'})
        self.intent_refs=[q.reference(self.root,p) for p in self.approved]
        self.adapter = SimpleNamespace(dependency_refs=lambda *args: (self.resolution_ref,*self.intent_refs),
            validate=lambda *args: tuple(self.approved),charge_seconds=lambda *args:q.admin_wall_charge(self.root))
        self.value = {'schema': q.BINDING_SCHEMA, 'files': [self.protected, *self.tool_refs],
            'inputs': [self.prior_ref, self.failed_ref, self.wall_ref, self.resolution_ref,*self.intent_refs],
            'resource_continuation': {'schema': 'd146-resource-continuation/1', 'tool_version': q.TOOL_VERSION,
                'prior_binding_ref': self.prior_ref, 'admin_resolution_ref': self.resolution_ref, 'adapter_ref': self.adapter_ref,
                'prior_failed_result_ref': self.failed_ref, 'prior_failed_wall_ref': self.wall_ref, 'startup_intent_count': 5,
                'admin_wall_charge_seconds': 34}}
        self.prior_patch = patch.object(q, 'PRIOR_BINDING', (q.PRIOR_BINDING[0], self.prior_ref['sha256']))
        self.prior_patch.start(); self.addCleanup(self.prior_patch.stop)
        self.adapter_patch = patch.object(q, 'load_adapter', return_value=self.adapter)
        self.adapter_patch.start(); self.addCleanup(self.adapter_patch.stop)

    def validate(self):
        row = self.write(q.BINDING_REL, self.value)
        return q.validate_addon(self.root, row['sha256'])

    def test_bound_exact_five_and_failed_original_preserved(self):
        value, approved = self.validate()
        self.assertEqual(len(approved), 5)
        self.assertFalse(json.loads((self.root / self.failed_ref['path']).read_bytes())['resources_released'])

    def test_cannot_drop_an_old_member(self):
        self.value['files'].remove(self.protected)
        with self.assertRaisesRegex(ValueError, 'OLD_MEMBER_NOT_PRESERVED'): self.validate()

    def test_unbound_resolution_dependency_blocks(self):
        extra = self.write('extra-closure.bin', b'new closure')
        self.adapter.dependency_refs = lambda *args: (self.resolution_ref, extra)
        with self.assertRaisesRegex(ValueError, 'RESOLUTION_DEPENDENCY_NOT_BOUND'): self.validate()

    def test_sixth_or_wrong_startup_intent_blocks(self):
        self.adapter.validate = lambda *args: tuple(self.approved + [self.root / q.STARTUP_REL / '06.intent.json'])
        with self.assertRaisesRegex(ValueError, 'STARTUP_INTENT_SET'): self.validate()

    def test_failed_result_relabelled_as_released_blocks(self):
        failed = json.loads((self.root / self.failed_ref['path']).read_bytes()); failed['resources_released'] = True
        changed = self.write(self.failed_ref['path'], failed)
        self.value['resource_continuation']['prior_failed_result_ref'] = changed
        self.value['inputs'] = [changed if row['path'] == changed['path'] else row for row in self.value['inputs']]
        with self.assertRaisesRegex(ValueError, 'FAILED_RUN_CHANGED'): self.validate()

    def test_no_true_boolean_in_intent_count_or_file_bytes(self):
        self.value['resource_continuation']['startup_intent_count'] = True
        with self.assertRaisesRegex(ValueError, 'ADDON_FIELDS'): self.validate()
        with self.assertRaisesRegex(ValueError, 'REF_IDENTITY'):
            q.checked_ref(self.root, {**self.protected, 'bytes': True})

    def test_admin_wall_charge_cannot_be_zeroed_or_boolean(self):
        for number in (0, True, 33):
            self.value['resource_continuation']['admin_wall_charge_seconds'] = number
            with self.assertRaisesRegex(ValueError, 'ADMIN_WALL_CHARGE'): self.validate()

    def test_freeze_producer_consumer_backs_up_single_CMD_without_collecting_active_stdout(self):
        original=(self.root/'Run-Semantic-Acceptance.cmd').read_bytes()
        self.write(q.HOME_REL+'/resource-continuation/active-stdout.log',b'not a frozen input')
        self.adapter.resolution_reference=lambda _:self.resolution_ref
        with patch.object(freeze,'runner_module',return_value=q):out=freeze.main(self.root,self.resolution_ref)
        value,approved=q.validate_addon(self.root,out['binding_ref']['sha256'])
        self.assertEqual(len(approved),5)
        self.assertEqual((self.root/q.HOME_REL/'resource-continuation/launcher-before.bin').read_bytes(),original)
        actual=(self.root/'Run-Semantic-Acceptance.cmd').read_bytes();digest=out['binding_ref']['sha256'].encode()
        self.assertEqual(hashlib.sha256(actual.replace(digest,b'0'*64)).hexdigest(),value['launcher_masked_sha256'])
        self.assertFalse(any(row['path'].endswith('active-stdout.log') for row in value['inputs']))
        self.assertEqual(json.loads((self.root/self.failed_ref['path']).read_bytes())['resources_released'],False)
        with patch.object(freeze,'runner_module',return_value=q):
            with self.assertRaisesRegex(ValueError,'ALREADY_FROZEN'):freeze.main(self.root,self.resolution_ref)


if __name__ == '__main__':
    unittest.main()
