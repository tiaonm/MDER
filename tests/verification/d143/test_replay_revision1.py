"""r2派生序列化纯正负例及两次真实保存函数回放；不执行引擎或Docker。"""
from copy import deepcopy
import json
import hashlib
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[3]
for part in ('', 'src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))
from verification.d143 import replay_revision1 as e


class ProjectionChecks(unittest.TestCase):
    def test_only_exact_schema_is_projected_and_input_is_not_mutated(self):
        for schema in e.DERIVED_SCHEMAS:
            value={'schema':schema,'projects':[{'state':'partial_or_missing','null':None}]}
            original=deepcopy(value); projected=e.projected(value)
            self.assertEqual(value,original)
            self.assertEqual({key:projected[key] for key in e.METADATA},e.METADATA)
            self.assertEqual(projected['projects'],original['projects'])
        for other in ({'schema':'se.rule_result/1','authority':'D142'}, {'schema':e.DIAGNOSTIC_SCHEMA+'x'},
                      b'raw stdout', [value], None):
            self.assertIs(e.projected(other),other)

    def test_projection_is_idempotent_and_all_conflicts_refused(self):
        for schema in e.DERIVED_SCHEMAS:
            value={'schema':schema,'phase':'targeted'}
            self.assertEqual(e.projected(e.projected(value)),e.projected(value))
            for field in e.METADATA:
                with self.subTest(schema=schema,field=field), self.assertRaisesRegex(ValueError,'DIAGNOSTIC_METADATA_CONFLICT'):
                    e.projected({**value,field:'conflicting-origin'})

    def test_put_rejects_before_old_writer_can_overwrite_conflicting_metadata(self):
        put=Mock(); r=SimpleNamespace(encoded=lambda value:json.dumps(value).encode(),put=put)
        e.install_projection(r)
        with self.assertRaisesRegex(ValueError,'DIAGNOSTIC_METADATA_CONFLICT'):
            r.put('unused',{'schema':e.DIAGNOSTIC_SCHEMA,'authority':'D142'})
        put.assert_not_called()

    def test_non_diagnostic_canonical_bytes_are_identical(self):
        encoder=lambda value:json.dumps(value,sort_keys=True,ensure_ascii=False,separators=(',',':')).encode()
        r=SimpleNamespace(encoded=encoder,put=Mock()); e.install_projection(r)
        for value in ({'schema':'se.rule_job/1','authority':'D142','value':None},
                      {'schema':'d143-completed-phase/1','counter':130}, {'gaps':[], 'unknown':True}):
            self.assertEqual(r.encoded(value),encoder(value))

    def test_changed_frozen_entry_is_refused_before_compilation(self):
        with tempfile.TemporaryDirectory(prefix='d143-r2-entry-pure-') as name:
            path=Path(name)/e.ENTRY['path']; path.parent.mkdir(parents=True)
            path.write_bytes(b'raise AssertionError("not executed")')
            with self.assertRaisesRegex(ValueError,'FROZEN_ENTRY_CHANGED'):
                e.load_entry(name)

    def test_extra_wall_is_read_exactly_not_accumulated(self):
        r=SimpleNamespace(read_ref=Mock(return_value=b'{}'),document=Mock(return_value={'seconds':40.76599999982864}))
        self.assertEqual(e.extra_wall(r),40.76599999982864)
        self.assertEqual(e.extra_wall(r),40.76599999982864)
        self.assertEqual(r.read_ref.call_args.args[0],e.PREVIOUS_WALL)

    def test_runtime_wall_keeps_parent_total_and_adds_only_prior_D143_once(self):
        r=SimpleNamespace(encoded=lambda value:json.dumps(value).encode(),put=Mock(),
            read_ref=Mock(return_value=b'{}'),document=Mock(return_value={'seconds':40.76599999982864}))
        old_wall=Mock(return_value=149.76600000006147)
        a=SimpleNamespace(HOME=ROOT/'runtime/d143',wall_spent=old_wall)
        parent=SimpleNamespace(runtime=Mock(return_value=(r,a)))
        with patch.object(e,'load_entry',return_value=parent):
            _,current=e.runtime()
        for _ in range(2):
            self.assertEqual(current.wall_spent('new-run'),190.5319999998901)
        self.assertEqual(old_wall.call_count,2)

    def test_runtime_retains_D142_counter_and_original_resource_criteria(self):
        r,a=e.runtime()
        self.assertEqual(r.HOME,ROOT/'runtime/d142')
        self.assertEqual(a.HOME,ROOT/'runtime/d143/r2')
        self.assertEqual(r.BUDGET['docker_commands_maximum'],720)
        self.assertEqual(r.BUDGET['host_minimum_bytes'],4*1024**3)
        self.assertEqual(r.BUDGET['file_deadline_ms'],5000)


class ReplayChecks(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='d143-r2-replay-pure-'); self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        parent=e.load_entry(); self.r,self.a=parent.runtime(ROOT)
        e.install_projection(self.r)
        self.patches=[patch.object(self.r,'ROOT',self.root), patch.object(self.r,'HOME',self.root/'runtime/d142')]
        for item in self.patches:
            item.start(); self.addCleanup(item.stop)
        self.parent142=parent.load_parent(ROOT)
        self.out=self.root/'runtime/d143/r2/phase'; self.out.mkdir(parents=True)
        source=self.root/'runtime/d142/actual-project'; source.mkdir(parents=True)
        (source/'stderr.log').write_bytes(b'original diagnostic bytes\n')
        self.projects=[{'name':'actual-project','directory':str(source)}]
        self.reader=Mock(return_value={'state':'complete','events':[{'original':True,'sources':None}]})
        # 复用旧写入器新增4字段的真实行为；它只写本临时项目，不触及任何旧证据。
        def writer(path,value):
            path=Path(path)
            if type(value) is dict and 'schema' in value:
                value={**value,**e.METADATA}
            self.r.save_new(self.r.ordinary(path),value if type(value) is bytes else self.r.encoded(value))
        self.r.put=writer

    def save(self,**kwargs):
        return self.parent142.save_diagnostics(self.a,'targeted',self.projects,self.out,self.reader,**kwargs)

    def test_save_then_two_replays_are_byte_identical_with_metadata_retained(self):
        self.save(); path=self.out/'evaluation-diagnostics.json'; original=path.read_bytes()
        self.save(reuse=True); self.save(reuse=True)
        self.assertEqual(path.read_bytes(),original); self.assertEqual(self.reader.call_count,3)
        self.assertEqual({k:json.loads(original)[k] for k in e.METADATA},e.METADATA)
        self.assertEqual(json.loads(original)['projects'][0]['document']['events'][0]['sources'],None)

    def test_changed_saved_metadata_is_not_ignored_on_replay(self):
        self.save(); path=self.out/'evaluation-diagnostics.json'; value=json.loads(path.read_bytes())
        value['authority']='different-authority'
        path.write_bytes(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode())
        with self.assertRaisesRegex(ValueError,'DIAGNOSTIC_REPLAY_CHANGED'):
            self.save(reuse=True)

    def test_changed_actual_diagnostic_content_is_not_normalized_away(self):
        self.save(); self.reader.return_value={'state':'complete','events':[{'changed':True}]}
        with self.assertRaisesRegex(ValueError,'DIAGNOSTIC_REPLAY_CHANGED'):
            self.save(reuse=True)

    def retained_report_shapes(self):
        # 只读既有派生原件的实际字段形状，不重验项目；真实生产链双回放由M在冻结后完成。
        state=ROOT/'runtime/d143/phase-state'/e.PREVIOUS_BINDING['sha256']/'targeted'
        return [(kind,json.loads((state/(kind+'-breakableflask.json')).read_bytes()))
                for kind in ('reference','comparison')]

    def test_retained_report_shapes_first_write_then_two_equal_projection_replays(self):
        for kind,value in self.retained_report_shapes():
            generated={key:item for key,item in value.items() if key not in e.METADATA}
            path=self.out/(kind+'.json');self.r.put(path,generated);before=path.read_bytes()
            for _ in range(2):
                self.assertEqual(before,self.r.encoded(generated))
            self.assertEqual(json.loads(before),value)
            self.assertEqual(path.read_bytes(),before)

    def test_retained_report_content_changes_are_not_normalized_away(self):
        for kind,value in self.retained_report_shapes():
            with self.subTest(kind=kind):
                path=self.out/(kind+'.json');self.r.put(path,value)
                changed=deepcopy(value);changed['notice']='changed producer content'
                self.assertNotEqual(path.read_bytes(),self.r.encoded(changed))


class BindingChecks(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='d143-r2-binding-pure-');self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.home=self.root/'runtime/d143/r2'
        self.parent=e.load_entry();self.r,_=self.parent.runtime(ROOT)
        for obj,key,value in ((self.r,'ROOT',self.root),):
            p=patch.object(obj,key,value);p.start();self.addCleanup(p.stop)
        # 本例执行真实r2绑定验证门；父完整语义计划门另有冻结原用例，这里仅mock其末级调用。
        self.parent.validate_plan=Mock()
        self.write('runtime/d143/actual-binding.json',{'original':'c5 synthetic intact'})
        self.write('runtime/d143/prior-wall.json',{'seconds':40.76599999982864})
        for field,name in (('PREVIOUS_BINDING','runtime/d143/actual-binding.json'),
                           ('PREVIOUS_WALL','runtime/d143/prior-wall.json')):
            p=patch.object(e,field,self.r.ref(self.root/name));p.start();self.addCleanup(p.stop)
        for name in ('runtime/d143/continuation-plan.json','runtime/d143/r2/continuation-plan.json'):
            self.write(name,{'synthetic_plan':True})
        names=['tests/verification/d143/'+name for name in ('entry.py','possible_checks.py','replay_revision1.py')]
        for name in names:
            self.write(name,b'# benign fixture; not executed\n')
        self.value={'schema':'d143-possible-risk-continuation-binding/1','method':self.parent.METHOD,
            'parent_binding':self.parent.PARENT_BINDING,'parent_entry':self.parent.PARENT_ENTRY,
            'files':[self.r.ref(self.root/name) for name in names],
            'inputs':[e.PREVIOUS_BINDING,e.PREVIOUS_WALL,self.r.ref(self.root/'runtime/d143/continuation-plan.json'),
                      self.r.ref(self.home/'continuation-plan.json')]}

    def write(self,name,value):
        path=self.root/name;path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(value if type(value) is bytes else self.r.encoded(value))

    def freeze_fixture(self):
        prefix=b'python -m harmless --binding-sha256 '
        self.value['launcher_masked_sha256']=hashlib.sha256(prefix+b'0'*64+b'\r\n').hexdigest()
        self.write('runtime/d143/r2/actual-binding.json',self.value)
        identity=self.r.sha(self.home/'actual-binding.json')
        self.write('Run-Semantic-Acceptance.cmd',prefix+identity.encode()+b'\r\n')
        return identity

    def test_old_c5_binding_is_required_input_not_this_revision_self_reference(self):
        identity=self.freeze_fixture()
        value=e.verify_binding(self.parent,self.r,self.home,identity)
        self.assertIn(e.PREVIOUS_BINDING,value['inputs'])
        self.parent.validate_plan.assert_called_once()

    def test_actual_r2_self_reference_still_rejected(self):
        self.value['inputs'].append({'path':'runtime/d143/r2/actual-binding.json','bytes':0,'sha256':'0'*64})
        with self.assertRaisesRegex(ValueError,'RAW_SELF_REFERENCE'):
            e.verify_binding(self.parent,self.r,self.home,self.freeze_fixture())

    def test_previous_wall_cannot_be_omitted_to_reset_allowance(self):
        self.value['inputs'].remove(e.PREVIOUS_WALL)
        with self.assertRaisesRegex(ValueError,'PRIOR_ACCEPTANCE_NOT_BOUND'):
            e.verify_binding(self.parent,self.r,self.home,self.freeze_fixture())

    def test_recomputed_copy_ref_cannot_change_old_plan_meaning(self):
        self.write('runtime/d143/r2/continuation-plan.json',{'different_plan':True})
        self.value['inputs'][-1]=self.r.ref(self.home/'continuation-plan.json')
        with self.assertRaisesRegex(ValueError,'PLAN_COPY_CHANGED'):
            e.verify_binding(self.parent,self.r,self.home,self.freeze_fixture())

    def test_root_plan_and_wrapper_must_both_be_bound(self):
        self.value['inputs']=[row for row in self.value['inputs'] if row['path']!='runtime/d143/continuation-plan.json']
        with self.assertRaisesRegex(ValueError,'AUTHORITY_NOT_BOUND'):
            e.verify_binding(self.parent,self.r,self.home,self.freeze_fixture())


if __name__=='__main__':
    unittest.main()
