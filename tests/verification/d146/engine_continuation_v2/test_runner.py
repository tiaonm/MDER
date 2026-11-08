"""E21纯工程正负例：方法身份、原分母及跨两次宿主转换的精确资源授权。"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from verification.d146.engine_continuation_v2 import runner as q

ROOT = Path(__file__).resolve().parents[4]


class CoordinatorTests(unittest.TestCase):
    def plan(self):
        plan = json.loads((ROOT / 'runtime/d146/r3/engine-continuation-e0020/phase-plan.json').read_bytes())
        plan['schema'], plan['version'] = 'd146-e21-phase-plan/1', q.VERSION
        original = deepcopy(next(row for row in plan['phases'] if row['id'] == 'new-models'))
        original['id'] = 'e0020-models'; plan['phases'].insert(2, original)
        plan['task_inputs_ref'] = {'path': q.STORE_REL + '/task-inputs.json', 'bytes': 0, 'sha256': '0' * 64}
        for phase in plan['phases']: phase['revision'], phase['rule_pack'] = q.METHODS[phase['id']]
        return plan

    def test_private_source_is_sha_pinned_and_original_unchanged(self):
        raw = (ROOT / q.SOURCE[0]).read_bytes(); module = q.private_implementation()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), q.SOURCE[1])
        self.assertEqual((ROOT / q.SOURCE[0]).read_bytes(), raw)
        self.assertEqual(module.__file__, q.__file__)
        self.assertEqual(module.MAPPING_SOURCE, q.MAPPING_SOURCE)

    def test_actual_HOME_version_outer_inner_and_budget(self):
        core = q.make_coordinator()
        self.assertEqual(core.HOME, ROOT / 'runtime/d146/r3')
        self.assertEqual((core.VERSION, core.REVISION), ('0.36.0rc6', 'e0021-i3'))
        self.assertEqual(core.count(), 69)
        self.assertEqual(core.utility().wall_spent(core), 419.48300000000745)
        self.assertEqual(core.engine_resource.PRIOR_BINDING[1], '89aaad3e0ab5d852d8998e82031261cbfd3f0134288e51bbad3f2e1712090be9')
        self.assertEqual(q.PRIOR_RESOURCE[1], '3d09311315433f09eb156c2f439d76909734c9a2124512ffa485279219e0cb38')
        self.assertEqual(core.BUDGET['file_deadline_ms'], 5000)
        self.assertEqual(core.BUDGET['host_minimum_bytes'], 4294967296)

    def test_all_original_groups_remain_required_in_order(self):
        core = q.make_coordinator(); plan = self.plan(); q.validate_plan(plan, core)
        self.assertIn('e0020-models', q.PHASES); self.assertIn('e0016-models', q.PHASES)
        plan['phases'] = [p for p in plan['phases'] if p['id'] != 'e0016-models']
        with self.assertRaisesRegex(ValueError, 'PHASE_ORDER'): q.validate_plan(plan, core)

    def test_new_models_only_can_be_omitted(self):
        core = q.make_coordinator(); plan = self.plan()
        plan['phases'] = [p for p in plan['phases'] if p['id'] != 'new-models']; q.validate_plan(plan, core)
        plan['phases'] = [p for p in plan['phases'] if p['id'] != 'e0020-models']
        with self.assertRaisesRegex(ValueError, 'PHASE_ORDER'): q.validate_plan(plan, core)

    def test_prior_method_is_not_accepted_under_new_plan(self):
        core = q.make_coordinator(); plan = self.plan(); plan['phases'][0]['revision'] = 'e0020-i3'
        with self.assertRaisesRegex(ValueError, 'PHASE_METHOD'): q.validate_plan(plan, core)

    def test_full_effect_must_reuse_exact_targeted_scope(self):
        core = q.make_coordinator(); plan = self.plan()
        full = next(p for p in plan['phases'] if p['id'] == 'full-effect')
        full['scope_ref'] = {**full['scope_ref'], 'sha256': '0' * 64}
        with self.assertRaisesRegex(ValueError, 'FULL_EFFECT_SAME_JOB'): q.validate_plan(plan, core)

    def test_exact_new_composition_parent_and_actual_increment_required(self):
        engine, archive = {'sha256': '1' * 64}, {'sha256': '2' * 64}
        composition = {'parent_composition_sha256': q.PARENT_COMPOSITION,
            'e_increment_manifest_sha256': engine['sha256'], 'e_increment_archive_sha256': archive['sha256']}
        q.composition_origin(composition, engine, archive)
        for field in composition:
            with self.assertRaisesRegex(ValueError, 'COMPOSITION_ORIGIN'):
                q.composition_origin({**composition, field: '0' * 64}, engine, archive)

    def test_binding_guard_still_contains_original_CMD_API_and_carry_checks(self):
        private = q.private_implementation(); resource = private.resource_module()
        parent = resource.private_module(ROOT, *private.PARENT)
        private.extend_binding_verifier(parent, (ROOT / private.PARENT[0]).read_bytes())
        constants = repr(parent.verify_binding.__code__.co_consts)
        for name in ('LAUNCHER_CHANGED', 'API_CONTRACT_NOT_BOUND', 'CARRY_REF_NOT_BOUND', 'PARENT_METHOD_NOT_BOUND'):
            self.assertIn(name, constants)
        self.assertIn(q.PLAN_REL, constants); self.assertIn(q.BINDING_REL, constants)


class HostAuthorityTests(unittest.TestCase):
    def setUp(self):
        # 临时目录明确位于工程runtime下；自动清理只处理本例新建的普通良性文件。
        self.temp = tempfile.TemporaryDirectory(dir=ROOT / 'runtime'); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve(); self.assertTrue(self.root.is_relative_to(ROOT / 'runtime'))
        self.resource = q.resource_module()
        self.version = 'src/product_console/__init__.py'
        self.unchanged_host = 'src/product_console/static/security.js'
        old_version = self.write('CAS/version-v4.blob', b'v4')
        before_version = self.write('CAS/version-v5.blob', b'v5')
        old_ui = self.write('CAS/UI-v4.blob', b'E19 UI')
        current_ui = self.write(self.unchanged_host, b'E20 UI remains')
        inner_version = dict(old_version, path=self.version); inner_ui = dict(old_ui, path=self.unchanged_host)
        prior_version = dict(before_version, path=self.version)
        self.after = self.write(self.version, b'v6')
        self.protected = self.write('rules/original.bin', b'original protected rule')
        old_tools = [self.write(name, b'frozen resource tool') for name in self.resource.REQUIRED_TOOLS]
        self.inner = self.write(self.resource.PRIOR_BINDING[0], {'schema': 'd146-r3-acceptance-binding/1',
            'files': [inner_version, inner_ui, self.protected, *old_tools], 'inputs': []})
        failed = self.write(self.resource.FAILED_REL + '/result.json', {'schema': 'd146-r3/1',
            'binding_sha256': self.inner['sha256'], 'error': 'D145_PRIOR_RESOURCE_UNKNOWN', 'phases': [],
            'resources_released': False, 'Docker_commands_D145_D146_cumulative': 47})
        wall = self.write(self.resource.FAILED_REL + '/wall-accounting.json', {'schema': 'd145-wall-accounting/1', 'seconds': 6.172000000020489})
        intents = [self.write(self.resource.STARTUP_REL + f'/{i:02d}.intent.json',
            {'started_at': f'2026-11-07T00:00:0{i}+00:00'}) for i in range(1, 6)]
        resolution = self.write(q.HOME_REL + '/resource-continuation/admin-resolution.json', {'schema': 'benign-resolution/1'})
        resource_addon = {'schema': 'd146-resource-continuation/1', 'tool_version': self.resource.TOOL_VERSION,
            'prior_binding_ref': self.inner, 'admin_resolution_ref': resolution,
            'adapter_ref': next(x for x in old_tools if x['path'] == self.resource.ADAPTER_REL),
            'prior_failed_result_ref': failed, 'prior_failed_wall_ref': wall,
            'startup_intent_count': 5, 'admin_wall_charge_seconds': 34}
        self.prior = {'schema': q.BINDING_SCHEMA, 'files': [prior_version, current_ui, self.protected, *old_tools],
            'inputs': [self.inner, failed, wall, resolution, *intents], 'resource_continuation': resource_addon}
        self.prior_ref = self.write(q.PRIOR_RESOURCE[0], self.prior)
        manifest = self.write('CAS/version-manifest.json', {'schema': 'benign-version/1'})
        snapshot = self.write(q.STORE_REL + '/host-before-proof.json',
            {'preimages': [{'path': self.version, 'before_ref': before_version}], 'version_store_ref': manifest})
        self.transition = {'schema': 'd146-e21-host-transition/1', 'tool_version': q.TOOL_VERSION,
            'before_snapshot_ref': snapshot, 'changes': [{'path': self.version, 'before_ref': before_version, 'after_ref': self.after}],
            'historical_grades_rewritten': False}
        self.transition_ref = self.write(q.STORE_REL + '/host-transition.json', self.transition)
        tools = [self.write('tests/verification/d146/engine_continuation_v2/' + name, b'new tool')
                 for name in ('runner.py', 'prepare.py', 'freeze.py', 'README.md')]
        mapper = self.write(q.MAPPING_PATH, (ROOT / q.MAPPING_PATH).read_bytes())
        composer = self.write('tools/native_i3_followup_v5/compose.py', b'new composer')
        self.value = deepcopy(self.prior)
        self.value.update(schema=q.BINDING_SCHEMA, version=q.VERSION, revision=q.REVISION, prior_binding_ref=self.prior_ref)
        self.value['files'] = [self.after, current_ui, self.protected, *old_tools, *tools, mapper, composer]
        self.value['inputs'] += [self.prior_ref, before_version, self.after, snapshot, manifest, self.transition_ref]
        self.value['engine_continuation'] = {'schema': 'd146-engine-continuation/1', 'tool_version': q.TOOL_VERSION,
            'prior_resource_binding_ref': self.prior_ref, 'host_transition_ref': self.transition_ref, 'mapper_ref': mapper}
        self.resource.PRIOR_BINDING = (self.resource.PRIOR_BINDING[0], self.inner['sha256'])
        adapter = SimpleNamespace(dependency_refs=lambda *_: (resolution, *intents),
            validate=lambda *_: tuple(self.root / row['path'] for row in intents), charge_seconds=lambda *_: 34)
        self.resource.load_adapter = lambda *_: adapter
        patcher = patch.object(q, 'PRIOR_RESOURCE', (q.PRIOR_RESOURCE[0], self.prior_ref['sha256']))
        patcher.start(); self.addCleanup(patcher.stop)

    def write(self, name, value):
        path = self.root / name; path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(self.resource.encoded(value) if type(value) is dict else value)
        return self.resource.reference(self.root, path)

    def validate(self):
        row = self.write(q.STORE_REL + '/host-transition.json', self.transition)
        self.value['engine_continuation']['host_transition_ref'] = row
        self.value['inputs'] = [r for r in self.value['inputs'] if r['path'] != row['path']] + [row]
        binding = self.write(q.BINDING_REL, self.value)
        return q.validate_engine_addon(self.root, binding['sha256'], self.resource)

    def test_one_new_host_change_keeps_other_E20_host_after(self):
        value, approved = self.validate()
        self.assertEqual(len(approved), 5)
        self.assertEqual(value['resource_continuation']['prior_binding_ref'], self.inner)
        cumulative = self.resource._e21_cumulative_host_transitions
        self.assertEqual(set(cumulative), {self.version, self.unchanged_host})
        self.assertEqual(cumulative[self.unchanged_host]['sha256'], hashlib.sha256(b'E20 UI remains').hexdigest())

    def test_unchanged_host_cannot_be_changed_without_this_transition(self):
        row = self.write(self.unchanged_host, b'unapproved UI')
        self.value['files'] = [row if r['path'] == row['path'] else r for r in self.value['files']]
        with self.assertRaisesRegex(ValueError, 'INHERITED_HOST_CHANGED_WITHOUT_TRANSITION'): self.validate()

    def test_ordinary_rule_does_not_enter_cumulative_exceptions(self):
        row = self.write(self.protected['path'], b'unapproved rule')
        self.value['files'] = [row if r['path'] == row['path'] else r for r in self.value['files']]
        with self.assertRaisesRegex(ValueError, 'OLD_MEMBER_NOT_PRESERVED'): self.validate()

    def test_unknown_path_is_rejected(self):
        self.transition['changes'][0]['path'] = 'src/engine_protocol/new.py'
        with self.assertRaisesRegex(ValueError, 'TRANSITION_PATH'): self.validate()

    def test_wrong_CAS_preimage_is_rejected(self):
        self.transition['changes'][0]['before_ref']['sha256'] = '0' * 64
        with self.assertRaisesRegex(ValueError, 'TRANSITION_PREIMAGE'): self.validate()

    def test_duplicate_change_is_rejected(self):
        self.transition['changes'] *= 2
        with self.assertRaisesRegex(ValueError, 'TRANSITION_PATH'): self.validate()

    def test_missing_version_store_dependency_is_rejected(self):
        self.value['inputs'] = [r for r in self.value['inputs'] if r['path'] != 'CAS/version-manifest.json']
        with self.assertRaisesRegex(ValueError, 'TRANSITION_DEPENDENCY_NOT_BOUND'): self.validate()

    def test_old_E20_mapper_cannot_be_used_as_new_mapper(self):
        self.value['engine_continuation']['mapper_ref'] = {**self.value['engine_continuation']['mapper_ref'], 'sha256': '0' * 64}
        with self.assertRaisesRegex(ValueError, 'MAPPER_NOT_BOUND'): self.validate()

    def test_internal_resource_authority_cannot_point_to_outer_parent(self):
        self.value['resource_continuation']['prior_binding_ref'] = self.prior_ref
        with self.assertRaisesRegex(ValueError, 'RESOURCE_AUTHORITY_CHANGED'): self.validate()


if __name__ == '__main__': unittest.main()
