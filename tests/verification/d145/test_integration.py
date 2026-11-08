"""组合/登记边界纯契约：合成增量与模拟目录生成器，不是引擎效果验收。"""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import ast
import hashlib
import json
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT=Path(__file__).resolve().parents[3]
sys.path[:0]=[str(ROOT),str(ROOT/'src'),str(ROOT/'tests')]
from tools.native_i3_v5 import compose as tool
from verification.d145 import integration as api


class IntegrationChecks(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='d145-integration-pure-');self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name).resolve();self.home=self.root/'runtime/d145'
        self.parent_dir=self.root/tool.base.COMPOSITIONS/'benign-parent';self.parent_dir.mkdir(parents=True)
        self.original={'security_engine/rules/runner.py':b'# old benign runner\n',
                       'security_engine/development/catalogue_i3.py':b'# old benign catalogue\n'}
        source=ROOT/'runtime/security/native-engine/v1/compositions/d142-primary-r1'
        for pack in tool.LEGACY:
            for leaf in ('rules.json','models.json'):
                name='rules/'+pack+'/'+leaf;self.original[name]=(source/name).read_bytes()
        for name in ('tools/native_i3_v4/worker.py','tools/native_i3_v4/diagnostics.py'):
            self.original[name]=(ROOT/name).read_bytes()
        for name,raw in self.original.items():
            self.write(self.parent_dir/name,raw)
        old={'schema':'native-source-composition/1','version':'synthetic-parent','source_execution':False,
            'rule_pack':'e-development-mechanisms/0.2.3-rc1','files':[
                {**self.ref(self.parent_dir/name),'path':name} for name in sorted(self.original)],
            'parent_composition_sha256':'a'*64,'base_binding_sha256':'b'*64,
            'base_only_b2_source_manifest':'c'*64,'e_increment_manifest_sha256':'d'*64,'e_increment_archive_sha256':'e'*64}
        manifest=self.parent_dir/'composition-manifest.json';self.write(manifest,old)
        self.parent={'revision':'e0015-i3','composition_path':self.parent_dir.relative_to(self.root).as_posix(),
            'composition_sha256':self.ref(manifest)['sha256'],'rule_pack':old['rule_pack'],
            'rule_pack_sha256':tool.LEGACY[old['rule_pack']][0],'model_pack_sha256':tool.LEGACY[old['rule_pack']][1],
            'image_id':'sha256:33ea05663a0b1918b4dbcd22bb62c353217928a5a8e8535f9bc6b72189926c30',
            'docker_sha256':'f'*64,'engineering_workspaces':['1'*64],
            'worker_path':'tools/native_i3_v4/worker.py','admission':'engineering_only'}
        for key,value in (('PARENT_SHA',self.ref(manifest)['sha256']),('PARENT_PATH',self.ref(manifest)['path']),
                          ('PARENT_BYTES',self.ref(manifest)['bytes']),('PARENT_MEMBERS',len(self.original))):
            p=patch.object(tool,key,value);p.start();self.addCleanup(p.stop)
        for name in (tool.WORKER,tool.HELPER,'tools/native_i3_v5/__init__.py'):
            self.write(self.root/name,(ROOT/name).read_bytes())
        self.rules={'schema':'se.rule_pack/1','id':'e-development-mechanisms','version':'0.2.4-rc1',
                    'license':'CC0-1.0','rules':[{'id':'native.sql'}]}
        self.models={'schema':'se.function_model_pack/1','id':'e-development-mechanisms','version':'0.2.4-rc1',
                     'license':'CC0-1.0','models':[{'id':'synthetic-only'}]}
        self.production={'security_engine/rules/runner.py':b'# revised benign runner\n',
                         'security_engine/metadata.py':b'# benign metadata\n'}
        self.approved=self.home/'approved-increment.json';self.mapping=None
        self.write_increment()
        self.done=SimpleNamespace(returncode=0,stdout=tool.base._encoded([self.rules,self.models]),stderr=b'')

    def write(self,path,value):
        path.parent.mkdir(parents=True,exist_ok=True)
        path.write_bytes(value if type(value) is bytes else tool.base._encoded(value))

    def ref(self,path):
        return tool.base._ref(self.root,path)

    def write_increment(self,*,wrong_parent=False,wrong_preimage=False):
        archive=self.home/'source.zip';archive.parent.mkdir(parents=True,exist_ok=True)
        with zipfile.ZipFile(archive,'w') as z:
            for name,raw in self.production.items():
                z.writestr(name,raw)
        rows=[]
        for name,raw in self.production.items():
            target=tool.production_path(name,self.mapping or {})
            before=self.original.get(target)
            rows.append({'path':name,'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'role':'production',
                'change':'modified' if before is not None else 'new',
                'parent_sha256':('0'*64 if wrong_preimage else hashlib.sha256(before).hexdigest()) if before is not None else None})
        parent={'path':tool.PARENT_PATH,'bytes':tool.PARENT_BYTES,'sha256':'0'*64 if wrong_parent else tool.PARENT_SHA}
        value={'schema':'e-engine-author-increment/1','immutable_after_handoff':True,'delta_only':True,
            'archive':self.ref(archive),'parent':{'native_composition':parent},'members':rows,'production_count':len(rows),
            'explicit_pack':{'rule_canonical_sha256':hashlib.sha256(tool.base._encoded(self.rules)).hexdigest(),
                             'model_canonical_sha256':hashlib.sha256(tool.base._encoded(self.models)).hexdigest()}}
        manifest=self.home/'e-manifest.json';self.write(manifest,value)
        approved={'manifest':self.ref(manifest),'archive':self.ref(archive),'allowed_production_paths':list(self.production)}
        if self.mapping is not None:
            approved['production_mapping']=self.mapping
        self.write(self.approved,approved)

    def compose(self,**kwargs):
        return tool.compose(self.root,parent=self.parent,approved_path=self.approved,out_home=self.home/'primary',
            name='d145-primary-r1',generate_primary=True,**kwargs)

    def test_approved_primary_uses_new_tree_and_unlinks_modified_parent_end(self):
        with patch.object(tool.subprocess,'run',return_value=self.done) as run:
            receipt=self.compose()
        destination=self.root/receipt['candidate']['composition_path']
        self.assertEqual((self.parent_dir/'security_engine/rules/runner.py').read_bytes(),self.original['security_engine/rules/runner.py'])
        self.assertEqual((destination/'security_engine/rules/runner.py').read_bytes(),self.production['security_engine/rules/runner.py'])
        self.assertFalse((destination/'security_engine/rules/runner.py').samefile(self.parent_dir/'security_engine/rules/runner.py'))
        self.assertTrue((destination/'security_engine/development/catalogue_i3.py').samefile(self.parent_dir/'security_engine/development/catalogue_i3.py'))
        self.assertEqual(receipt['candidate']['worker_path'],tool.WORKER);run.assert_called_once()

    def test_four_roles_generate_only_primary_and_keep_all_legacy_raw_bytes(self):
        with patch.object(tool.subprocess,'run',return_value=self.done) as run:
            receipts=api.compose(self.root,parent=self.parent,approved_path=self.approved,out_home=self.home/'roles',generate_primary=True)
        self.assertEqual(set(receipts),set(api.ROLES));run.assert_called_once()
        for role in ('compat15','compat14','compat13'):
            descriptor=receipts[role]['candidate'];destination=self.root/descriptor['composition_path']
            for leaf in ('rules.json','models.json'):
                relative='rules/'+descriptor['rule_pack']+'/'+leaf
                self.assertEqual((destination/relative).read_bytes(),self.original[relative])

    def test_parent_or_preimage_mismatch_stops_before_creating_destination(self):
        for kwargs,code in (({'wrong_parent':True},'INCREMENT_PARENT'),({'wrong_preimage':True},'INCREMENT_PREIMAGE')):
            with self.subTest(code=code):
                self.write_increment(**kwargs)
                with patch.object(tool.subprocess,'run') as run,self.assertRaisesRegex(ValueError,code):
                    self.compose()
                run.assert_not_called();self.assertFalse((self.root/tool.base.COMPOSITIONS/'d145-primary-r1').exists())

    def test_full_installation_parent_is_refused_before_tree_or_generator(self):
        # 注册入口继续严格；组合入口也不再生成包含installation扩展字段的坏descriptor。
        self.parent.update(schema='se.native_installation/1',adapter_version='fixture',
                           production_admission=False,rule_stage_version='fixture')
        with patch.object(tool.base,'_parent') as parent_read,patch.object(tool.subprocess,'run') as run:
            with self.assertRaisesRegex(ValueError,'PARENT_DESCRIPTOR_ONLY'):
                self.compose()
        parent_read.assert_not_called();run.assert_not_called()
        self.assertFalse((self.root/tool.base.COMPOSITIONS/'d145-primary-r1').exists())

    def test_staged_archive_requires_explicit_approved_mapping_not_suffix_guess(self):
        original=self.production;self.production={'engine_revisions/staged/'+name:raw for name,raw in original.items()}
        self.mapping={name:name.removeprefix('engine_revisions/staged/') for name in self.production}
        self.write_increment()
        with patch.object(tool.subprocess,'run',return_value=self.done):
            receipt=self.compose()
        self.assertEqual(set(receipt['production_mapping'].values()),set(original))
        with self.assertRaisesRegex(ValueError,'PRODUCTION_DESTINATION'):
            tool.production_path('engine_revisions/staged/security_engine/file.py',{})

    def test_unapproved_destination_and_unknown_revision_never_generate(self):
        with self.assertRaisesRegex(ValueError,'PRODUCTION_DESTINATION'):
            tool.production_path('security_engine/a.py',{'security_engine/a.py':'engine_protocol/other.py'})
        with patch.object(tool.subprocess,'run') as run,self.assertRaisesRegex(ValueError,'COMPOSITION_IDENTITY'):
            self.compose(revision='e0017-unapproved')
        run.assert_not_called()

    def test_generation_requires_explicit_approval_and_failure_retains_raws(self):
        with patch.object(tool.subprocess,'run') as run,self.assertRaisesRegex(ValueError,'EXPLICIT_APPROVAL'):
            tool.compose(self.root,parent=self.parent,approved_path=self.approved,out_home=self.home/'primary',name='d145-primary-r1')
        run.assert_not_called()
        failed=SimpleNamespace(returncode=9,stdout=b'failure-original',stderr=b'benign failure log')
        with patch.object(tool.subprocess,'run',return_value=failed),self.assertRaisesRegex(ValueError,'GENERATION_FAILED'):
            self.compose()
        self.assertEqual((self.home/'primary/catalogue.stdout').read_bytes(),failed.stdout)
        self.assertEqual((self.home/'primary/catalogue.stderr').read_bytes(),failed.stderr)
        self.assertEqual((self.parent_dir/'security_engine/rules/runner.py').read_bytes(),self.original['security_engine/rules/runner.py'])

    def test_catalogue_must_equal_E_frozen_canonical_handoff(self):
        done=deepcopy(self.done);changed=deepcopy(self.models);changed['models'].append({'id':'not-handoff'})
        done.stdout=tool.base._encoded([self.rules,changed])
        with patch.object(tool.subprocess,'run',return_value=done),self.assertRaisesRegex(ValueError,'CATALOGUE_HANDOFF_CHANGED'):
            self.compose()

    def test_catalogue_timeout_retains_partial_stdout_stderr_without_retry(self):
        error=tool.subprocess.TimeoutExpired('synthetic-generator',60,output=b'partial-original',stderr=b'partial-stderr')
        with patch.object(tool.subprocess,'run',side_effect=error) as run,self.assertRaisesRegex(ValueError,'GENERATION_TIMEOUT'):
            self.compose()
        run.assert_called_once()
        self.assertEqual((self.home/'primary/catalogue.stdout').read_bytes(),b'partial-original')
        self.assertEqual((self.home/'primary/catalogue.stderr').read_bytes(),b'partial-stderr')

    def test_unknown_host_profile_has_no_register_fallback_or_registry_write(self):
        config=self.root/tool.base.REGISTRY;self.write(config,{'schema':'security-native-candidates/1','candidates':{}})
        raw=config.read_bytes()
        with self.assertRaisesRegex(ValueError,'REVISION_UNKNOWN'):
            tool.register(self.root,{'revision':'not-an-approved-D145-profile'},before_path=self.home/'registry-before.json')
        self.assertEqual(config.read_bytes(),raw);self.assertFalse((self.home/'registry-before.json').exists())

    def test_proposals_are_not_host_changes_or_production_admission(self):
        for name in ('native_candidate.py','native_tool.py','native_adapter.py'):
            self.write(self.root/'src/product_console/security'/name,b'# benign host planning fixture\n')
        with patch.object(tool.subprocess,'run',return_value=self.done):
            receipt=self.compose()
        before={p:p.read_bytes() for p in (self.root/'src').rglob('*.py')}
        plan=api.host_change_plan(self.root,{'primary':receipt})
        self.assertFalse(plan['applied']);self.assertFalse(plan['production_admission'])
        self.assertEqual(plan['profiles'][0]['parent'],tool.PARENT_SHA)
        self.assertEqual(before,{p:p.read_bytes() for p in before})


class CatalogueGateChecks(unittest.TestCase):
    def gate(self,pack,names):
        from product_console.security import native_candidate as candidate
        path=ROOT/'src/product_console/security/native_candidate.py'
        module=ast.parse(path.read_bytes(),filename=str(path))
        function=next(node for node in module.body if isinstance(node,ast.FunctionDef)
                      and node.name=='validate_candidate_descriptor')
        start=next(index for index,node in enumerate(function.body) if isinstance(node,ast.Assign)
                   and any(isinstance(target,ast.Name) and target.id=='required' for target in node.targets))
        fragment=function.body[start:start+3]
        self.assertIsInstance(fragment[1],ast.If)
        self.assertEqual(ast.unparse(fragment[2]),"_require(required <= names, 'REQUIRED_MEMBER')")
        # 直接编译生产函数这三条准确成员门，不加入/替换任何生产profile；其余准入不由本例授予。
        scope={'selected':SimpleNamespace(pack=pack,worker=tool.WORKER),'names':set(names),
               'I3_PACK':candidate.I3_PACK,'_require':candidate._require}
        exec(compile(ast.fix_missing_locations(ast.Module(body=fragment,type_ignores=[])),str(path),'exec'),scope)
        return scope['required']

    def names(self,pack):
        return {tool.WORKER,'security_engine/rules/runner.py','rules/'+pack+'/rules.json',
                'rules/'+pack+'/models.json'}

    def test_new_pack_requires_and_accepts_only_present_catalogue_member(self):
        names=self.names(tool.PACK)
        with self.assertRaisesRegex(ValueError,'NATIVE_CANDIDATE_REQUIRED_MEMBER'):
            self.gate(tool.PACK,names)
        names.add('security_engine/development/catalogue_i3.py')
        self.assertIn('security_engine/development/catalogue_i3.py',self.gate(tool.PACK,names))

    def test_three_old_I3_packs_keep_their_original_catalogue_requirement(self):
        for pack in tool.LEGACY:
            with self.subTest(pack=pack),self.assertRaisesRegex(ValueError,'REQUIRED_MEMBER'):
                self.gate(pack,self.names(pack))

    def test_I2_member_gate_is_not_silently_widened_to_I3(self):
        pack='e-development-mechanisms/0.1.0-rc1'
        self.assertNotIn('security_engine/development/catalogue_i3.py',self.gate(pack,self.names(pack)))


if __name__=='__main__':
    unittest.main()
