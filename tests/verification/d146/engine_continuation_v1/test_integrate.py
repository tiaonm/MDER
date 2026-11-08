"""E20集成入口纯例：M外部摘要、准确范围与预检先行；不触真实registry或组成。"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from verification.d146.engine_continuation_v1 import integrate as q, runner

ROOT = Path(__file__).resolve().parents[4]


class MappingTests(unittest.TestCase):
    def approval(self, targets):
        mapping={q.PREFIX+target:target for target in targets}
        return {'manifest':{},'archive':{},'allowed_production_paths':list(mapping),'production_mapping':mapping}

    def test_rules_and_any_direct_semantic_module_not_only_old_three(self):
        value=self.approval(['security_engine/rules/sql_lookup.py','security_engine/semantics/parameter_identity.py'])
        self.assertEqual(q.production_mapping(value),value['production_mapping'])

    def test_source_lower_protocol_native_worker_ruledata_and_nested_modules_rejected(self):
        for target in ('security_engine/source_lower.py','security_engine/native/bridge.py',
            'engine_protocol/rules.py','tools/native_i3_v5/worker.py','rules/pack/rules.py',
            'security_engine/semantics/deep/values.py','security_engine/rules/../source_lower.py'):
            with self.subTest(target=target):
                with self.assertRaisesRegex(ValueError,'PRODUCTION_OUTSIDE_PRIVATE_SCOPE'):
                    q.production_mapping(self.approval([target]))

    def test_old_prefix_extra_fields_duplicate_or_unmapped_member_rejected(self):
        value=self.approval(['security_engine/rules/demo.py'])
        with self.assertRaisesRegex(ValueError,'APPROVAL_FIELDS'):q.production_mapping({**value,'allow_all':True})
        value['allowed_production_paths']*=2
        with self.assertRaisesRegex(ValueError,'EXACT_PRODUCTION_SCOPE'):q.production_mapping(value)
        value=self.approval(['security_engine/rules/demo.py']);old=next(iter(value['production_mapping']))
        value['production_mapping']={old.replace('e0020_parameter_identity_rc1','e0019_parameter_carrier_rc1'):'security_engine/rules/demo.py'}
        value['allowed_production_paths']=list(value['production_mapping'])
        with self.assertRaisesRegex(ValueError,'PRODUCTION_OUTSIDE_PRIVATE_SCOPE'):q.production_mapping(value)

    def test_casefold_destination_collision_rejected(self):
        value=self.approval(['security_engine/rules/demo.py','security_engine/rules/Demo.py'])
        with self.assertRaisesRegex(ValueError,'EXACT_PRODUCTION_SCOPE'):q.production_mapping(value)

    def test_expected_sha_has_no_self_reported_default(self):
        with patch.object(q,'dependencies',side_effect=AssertionError('must reject before loading')):
            for bad in (None,'','0'*63,'G'*64):
                with self.assertRaisesRegex(ValueError,'EXPECTED_SHA_REQUIRED'):q.preflight(bad,'0'*64)


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(dir=ROOT/'runtime');self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.resource=runner.resource_module(ROOT);self.calls=[]
        def write(path,value):
            p=self.root/path;p.parent.mkdir(parents=True,exist_ok=True)
            p.write_bytes(self.resource.encoded(value) if type(value) is dict else value)
            return self.resource.reference(self.root,p)
        self.write=write
        source=q.PREFIX+'security_engine/semantics/parameter_identity.py'
        member=write(source,b'benign = 1\n')
        archive=write('handoff/source.zip',b'benign archive bytes; ZIP boundary covered in real compose tests')
        self.author={'schema':'e-engine-author-increment/1','candidate_name':'e0020-i3','archive':archive,
            'members':[{**member,'role':'production','change':'new','parent_sha256':None,'parent_member':'security_engine/semantics/parameter_identity.py','parent_bytes':None}]}
        manifest=write('handoff/manifest.json',self.author)
        self.approved={'manifest':manifest,'archive':archive,'allowed_production_paths':[source],
            'production_mapping':{source:'security_engine/semantics/parameter_identity.py'}}
        write(runner.STORE_REL+'/approved-increment.json',self.approved)
        self.manifest_sha,self.archive_sha=manifest['sha256'],archive['sha256']
        self.parent_ref=write('parent/composition-manifest.json',{'files':[{'path':str(i),'bytes':0,'sha256':'0'*64} for i in range(416)]})
        self.parent={key:'benign' for key in ('revision','composition_sha256','composition_path','rule_pack')}
        self.parent.update(revision='e0019-i3',composition_sha256='1'*64)
        parent_install=write(runner.HOME_REL+'/primary/candidate-install.json',{'schema':'installation','production_admission':False,**self.parent})
        prior=write(runner.PRIOR_RESOURCE[0],{'files':[],'inputs':[parent_install]})
        patcher=patch.object(runner,'PRIOR_RESOURCE',(runner.PRIOR_RESOURCE[0],prior['sha256']))
        patcher.start();self.addCleanup(patcher.stop)
        self.profiles={}
        for role,(rev,pack) in runner.ROLES.items():
            self.profiles[rev]=SimpleNamespace(revision=rev,pack=pack,worker='worker.py',adapter='native-i3-adapter/0.1.0-rc1',
                parent='1'*64,increment_manifest=self.manifest_sha,increment_archive=self.archive_sha)
        self.profiles['e0019-i3']=SimpleNamespace(revision='e0019-i3')
        def profile(rev):self.calls.append(('profile',rev));return self.profiles[rev]
        def increment(root,path,contract,parent_rows):
            self.calls.append(('full_zip_increment',len(parent_rows)))
            return self.approved,self.author,{'security_engine/semantics/parameter_identity.py':(b'benign',{})}
        base=SimpleNamespace(_json=lambda b:json.loads(b),_identity=lambda root,row:self.resource.checked_ref(root,row),
            _rows=lambda rows:{row['path']:row for row in rows})
        self.composer=SimpleNamespace(base=base,WORKER='worker.py',PARENT_SHA='1'*64,PARENT_REF=self.parent_ref,
            parent_contract=lambda:{'fixture':'closed'},_impl=SimpleNamespace(_impl=SimpleNamespace(_increment=increment)))
        self.native=SimpleNamespace(ROW_FIELDS=set(self.parent),profile=profile,
            validate_candidate_descriptor=lambda root,row,p:self.calls.append(('validate_descriptor',set(row))))
        self.base=SimpleNamespace(put=lambda p,v:write(p.relative_to(self.root).as_posix(),v))
        self.deps={'composer':self.composer,'native':self.native,'resource':self.resource,'base':self.base}
        patcher=patch.object(q,'dependencies',return_value=self.deps);patcher.start();self.addCleanup(patcher.stop)

    def test_readonly_preflight_calls_original_full_ZIP_consumer_and_exact_parent_ROW_FIELDS(self):
        result=q.preflight(self.manifest_sha,self.archive_sha,root=self.root)
        self.assertEqual(set(result['parent']),self.native.ROW_FIELDS)
        self.assertIn(('full_zip_increment',416),self.calls)
        self.assertEqual(len(result['profiles']),4)
        self.assertFalse((self.root/runner.STORE_REL/'integration-receipts.json').exists())

    def test_m_expected_sha_mismatch_rejected_before_full_consumer(self):
        with self.assertRaisesRegex(ValueError,'APPROVED_ACTUAL_IDENTITY_CHANGED'):
            q.preflight('0'*64,self.archive_sha,root=self.root)
        self.assertNotIn(('full_zip_increment',416),self.calls)

    def test_missing_or_wrong_live_profile_rejected_before_composition(self):
        del self.profiles['e0020-i3-compat13']
        with self.assertRaises(KeyError):q.preflight(self.manifest_sha,self.archive_sha,root=self.root)
        self.assertNotIn(('full_zip_increment',416),self.calls)
        self.profiles['e0020-i3-compat13']=deepcopy(self.profiles['e0020-i3-compat14'])
        with self.assertRaisesRegex(ValueError,'HOST_PROFILE_IDENTITY'):q.preflight(self.manifest_sha,self.archive_sha,root=self.root)

    def test_parent_416_count_and_loose_author_members_are_not_trusted_labels(self):
        self.author['members'][0]['sha256']='0'*64
        path=self.root/self.approved['manifest']['path'];path.write_bytes(self.resource.encoded(self.author))
        self.approved['manifest']=self.resource.reference(self.root,path);self.manifest_sha=self.approved['manifest']['sha256']
        for profile in self.profiles.values():
            if hasattr(profile,'increment_manifest'):profile.increment_manifest=self.manifest_sha
        self.write(runner.STORE_REL+'/approved-increment.json',self.approved)
        with self.assertRaisesRegex(ValueError,'REF_CHANGED'):q.preflight(self.manifest_sha,self.archive_sha,root=self.root)

    def test_existing_partial_outputs_prevent_blind_composition_retry(self):
        path=self.root/runner.STORE_REL/'primary/candidate-install.json';path.parent.mkdir(parents=True);path.write_bytes(b'{}')
        with patch.object(q,'preflight',side_effect=AssertionError('must not rerun')):
            with self.assertRaisesRegex(ValueError,'EXISTING_INTEGRATION_OUTPUT'):q.main(self.manifest_sha,self.archive_sha,root=self.root)


if __name__ == '__main__':unittest.main()
