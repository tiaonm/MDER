"""E20薄接续纯契约：宿主前像只按六路径替换，资源内部身份与预算均不重置。"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from verification.d146.engine_continuation_v1 import freeze, runner as q

ROOT = Path(__file__).resolve().parents[4]


class CoordinatorTests(unittest.TestCase):
    def test_actual_private_chain_uses_e20_same_execution_HOME_and_continuous_budget(self):
        core = q.make_coordinator(ROOT)
        self.assertEqual(core.HOME, ROOT / q.HOME_REL)
        self.assertEqual(core.prepare_parent.HOME, core.HOME)
        self.assertEqual((core.VERSION, core.REVISION), ('0.36.0rc5', 'e0020-i3'))
        self.assertEqual(core.count(), 58)
        self.assertEqual(core.utility().wall_spent(core.HOME / 'run-20990101-000000-abcdef'), 375.85800000000745)
        self.assertEqual(core.engine_resource.PRIOR_BINDING[1], '89aaad3e0ab5d852d8998e82031261cbfd3f0134288e51bbad3f2e1712090be9')
        self.assertEqual(q.PRIOR_RESOURCE[1], '991fa5baa833c7f803662e6775c95c3c16dbbd462fc0754e1b901f708c00d186')

    def plan(self):
        old = json.loads((ROOT / q.HOME_REL / 'phase-plan.json').read_bytes())
        old['schema'], old['version'] = 'd146-e20-phase-plan/1', q.VERSION
        old['task_inputs_ref'] = {'path':q.STORE_REL+'/task-inputs.json','bytes':0,'sha256':'0'*64}
        phases = deepcopy(old['phases'])
        phase = deepcopy(next(x for x in phases if x['id'] == 'new-models')); phase['id'] = 'e0019-models'
        phases.insert(2, phase)
        for row in phases: row['revision'], row['rule_pack'] = q.METHODS[row['id']]
        old['phases'] = phases
        return old

    def test_all_e19_10_and_e16_25_groups_preserved_in_order(self):
        r = q.make_coordinator(ROOT); plan = self.plan()
        self.assertEqual(q.validate_plan(plan, r), plan)
        plan['phases'] = [x for x in plan['phases'] if x['id'] != 'new-models']
        q.validate_plan(plan, r)
        plan['phases'] = [x for x in plan['phases'] if x['id'] != 'e0016-models']
        with self.assertRaisesRegex(ValueError, 'PHASE_ORDER'): q.validate_plan(plan, r)

    def test_full_effect_cannot_dispatch_with_different_scope_or_legacy_method(self):
        r = q.make_coordinator(ROOT); plan = self.plan()
        full = next(x for x in plan['phases'] if x['id'] == 'full-effect')
        full['scope_ref'] = {**full['scope_ref'], 'sha256': '0' * 64}
        with self.assertRaisesRegex(ValueError, 'FULL_EFFECT_SAME_JOB'): q.validate_plan(plan, r)
        plan = self.plan(); plan['phases'][0]['revision'] = 'e0019-i3'
        with self.assertRaisesRegex(ValueError, 'PHASE_METHOD'): q.validate_plan(plan, r)

    def test_binding_extension_preserves_original_CMD_API_and_carry_guards(self):
        resource = q.resource_module(ROOT); parent = resource.private_module(ROOT, *q.PARENT)
        q.extend_binding_verifier(parent, (ROOT / q.PARENT[0]).read_bytes())
        constants = repr(parent.verify_binding.__code__.co_consts)
        for key in ('LAUNCHER_CHANGED', 'API_CONTRACT_NOT_BOUND', 'CARRY_REF_NOT_BOUND', 'PARENT_METHOD_NOT_BOUND'):
            self.assertIn(key, constants)
        self.assertIn(q.BINDING_SCHEMA, constants)
        self.assertIn(q.PLAN_REL, constants)

    def test_unchanged_original_CMD_not_silently_used_as_new_entry(self):
        mask = b'"tests\\verification\\d146\\resource_resume_v1\\runner.py" --binding-sha256 ' + b'0' * 64
        actual = mask.replace(b'0' * 64, q.PRIOR_RESOURCE[1].encode())
        prior = {'launcher_masked_sha256': hashlib.sha256(mask).hexdigest()}
        new = freeze.launcher_template(actual, prior)
        self.assertIn(b'engine_continuation_v1', new)
        with self.assertRaisesRegex(ValueError, 'LAUNCHER_PARENT_CHANGED'): freeze.launcher_template(actual + b'changed', prior)

    def test_composition_must_bind_exact_E20_manifest_archive_and_E19_parent(self):
        engine, archive = {'sha256':'1'*64}, {'sha256':'2'*64}
        value = {'parent_composition_sha256':'14866e1b1197ce32626e40149b43da603274252bc8e7822dba34c1a82b1b7151',
            'e_increment_manifest_sha256':engine['sha256'],'e_increment_archive_sha256':archive['sha256']}
        q.composition_origin(value,engine,archive)
        for field in value:
            with self.assertRaisesRegex(ValueError,'COMPOSITION_ORIGIN'):
                q.composition_origin({**value,field:'0'*64},engine,archive)


class HostAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=ROOT / 'runtime'); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.resource = q.resource_module(ROOT)
        def write(name, value):
            p = self.root / name; p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(self.resource.encoded(value) if type(value) is dict else value)
            return self.resource.reference(self.root, p)
        self.write = write
        self.name = 'src/product_console/__init__.py'
        self.before = write('CAS/old-version.blob', b'old version')
        old_row = {**self.before, 'path': self.name}
        self.after = write(self.name, b'new version')
        self.protected = write('unchanged-rule.bin', b'unchanged rule')
        old_tools = [write(name, b'old resource tool') for name in self.resource.REQUIRED_TOOLS]
        self.old_inner = write(self.resource.PRIOR_BINDING[0], {'schema': 'd146-r3-acceptance-binding/1',
            'files': [old_row, self.protected, *old_tools], 'inputs': []})
        self.failed = write(self.resource.FAILED_REL + '/result.json', {'schema':'d146-r3/1',
            'binding_sha256':self.old_inner['sha256'],'error':'D145_PRIOR_RESOURCE_UNKNOWN', 'phases':[],
            'resources_released':False,'Docker_commands_D145_D146_cumulative':47})
        self.wall = write(self.resource.FAILED_REL + '/wall-accounting.json', {'schema':'d145-wall-accounting/1','seconds':6.172000000020489})
        self.intent_refs = [write(self.resource.STARTUP_REL + f'/{i:02d}.intent.json',
            {'started_at':f'2026-11-07T00:00:0{i}+00:00'}) for i in range(1,6)]
        self.resolution = write(q.HOME_REL + '/resource-continuation/admin-resolution.json', {'schema':'fixture-resolution/1'})
        adapter_ref = next(row for row in old_tools if row['path'] == self.resource.ADAPTER_REL)
        resource_addon = {'schema':'d146-resource-continuation/1','tool_version':self.resource.TOOL_VERSION,
            'prior_binding_ref':self.old_inner,'admin_resolution_ref':self.resolution,'adapter_ref':adapter_ref,
            'prior_failed_result_ref':self.failed,'prior_failed_wall_ref':self.wall,'startup_intent_count':5,'admin_wall_charge_seconds':34}
        self.prior = {'schema':'d146-resource-acceptance-binding/1','files':[old_row,self.protected,*old_tools],
            'inputs':[self.old_inner,self.failed,self.wall,self.resolution,*self.intent_refs], 'resource_continuation':resource_addon}
        self.prior_ref = write(q.PRIOR_RESOURCE[0], self.prior)
        manifest = write('CAS/version-manifest.json', {'schema':'fixture-version/1'})
        self.snapshot = write(q.STORE_REL + '/host-before-version-store.json',
            {'preimages':[{'path':self.name,'before_ref':self.before}],'version_store_ref':manifest})
        self.transition = {'schema':'d146-e20-host-transition/1','tool_version':q.TOOL_VERSION,
            'before_snapshot_ref':self.snapshot,'changes':[{'path':self.name,'before_ref':self.before,'after_ref':self.after}],
            'historical_grades_rewritten':False}
        self.transition_ref = write(q.STORE_REL+'/host-transition.json',self.transition)
        new_tools = [write('tests/verification/d146/engine_continuation_v1/'+name,b'new tool') for name in ('runner.py','prepare.py','freeze.py','README.md')]
        mapper = write(q.MAPPING_PATH,(ROOT/q.MAPPING_PATH).read_bytes())
        composer = write('tools/native_i3_followup_v4/compose.py',b'new composer')
        self.value = deepcopy(self.prior)
        self.value.update(schema=q.BINDING_SCHEMA,version=q.VERSION,revision=q.REVISION,prior_binding_ref=self.prior_ref)
        self.value['files'] = [self.after,self.protected,*old_tools,*new_tools,mapper,composer]
        self.value['inputs'] += [self.prior_ref,self.before,self.after,self.snapshot,manifest,self.transition_ref]
        self.value['engine_continuation'] = {'schema':'d146-engine-continuation/1','tool_version':q.TOOL_VERSION,
            'prior_resource_binding_ref':self.prior_ref,'host_transition_ref':self.transition_ref,'mapper_ref':mapper}
        adapter = SimpleNamespace(dependency_refs=lambda *_:(self.resolution,*self.intent_refs),
            validate=lambda *_:tuple(self.root/row['path'] for row in self.intent_refs),charge_seconds=lambda *_:34)
        self.resource.PRIOR_BINDING=(self.resource.PRIOR_BINDING[0],self.old_inner['sha256'])
        self.resource.load_adapter=lambda *_:adapter
        patcher=patch.object(q,'PRIOR_RESOURCE',(q.PRIOR_RESOURCE[0],self.prior_ref['sha256']))
        patcher.start();self.addCleanup(patcher.stop)

    def validate(self):
        self.transition_ref=self.write(q.STORE_REL+'/host-transition.json',self.transition)
        self.value['engine_continuation']['host_transition_ref']=self.transition_ref
        self.value['inputs']=[row for row in self.value['inputs'] if row['path']!=self.transition_ref['path']]+[self.transition_ref]
        binding=self.write(q.BINDING_REL,self.value)
        return q.validate_engine_addon(self.root,binding['sha256'],self.resource)

    def test_approved_single_host_update_preserves_89aa_inner_and_991_outer(self):
        value, approved=self.validate()
        self.assertEqual(len(approved),5)
        self.assertEqual(value['resource_continuation']['prior_binding_ref'],self.old_inner)
        self.assertEqual(value['engine_continuation']['prior_resource_binding_ref'],self.prior_ref)

    def test_unrelated_rule_change_is_not_covered_by_host_permission(self):
        changed=self.write(self.protected['path'],b'changed forbidden rule')
        self.value['files']=[changed if row['path']==changed['path'] else row for row in self.value['files']]
        with self.assertRaisesRegex(ValueError,'OLD_MEMBER_NOT_PRESERVED'):self.validate()

    def test_unknown_transition_path_is_rejected(self):
        self.transition['changes'][0]['path']='src/other.py'
        with self.assertRaisesRegex(ValueError,'TRANSITION_PATH'):self.validate()

    def test_before_blob_wrong_identity_or_not_snapshot_member_is_rejected(self):
        self.transition['changes'][0]['before_ref']={**self.before,'sha256':'0'*64}
        with self.assertRaisesRegex(ValueError,'TRANSITION_PREIMAGE'):self.validate()

    def test_duplicate_transition_and_unbound_CAS_manifest_are_rejected(self):
        self.transition['changes']*=2
        with self.assertRaisesRegex(ValueError,'TRANSITION_PATH'):self.validate()
        self.transition['changes']=self.transition['changes'][:1]
        self.value['inputs']=[row for row in self.value['inputs'] if row['path']!='CAS/version-manifest.json']
        with self.assertRaisesRegex(ValueError,'TRANSITION_DEPENDENCY_NOT_BOUND'):self.validate()

    def test_files_inputs_must_share_same_new_identity(self):
        self.value['inputs']=[{**self.after,'sha256':'0'*64} if row['path']==self.name else row for row in self.value['inputs']]
        with self.assertRaisesRegex(ValueError,'MIXED_MEMBER'):self.validate()

    def test_internal_admin_closure_cannot_be_relabelled_to_outer_binding(self):
        self.value['resource_continuation']['prior_binding_ref']=self.prior_ref
        with self.assertRaisesRegex(ValueError,'RESOURCE_AUTHORITY_CHANGED'):self.validate()


if __name__ == '__main__':unittest.main()
