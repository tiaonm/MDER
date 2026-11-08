"""版本库正负例：只用本轮原创小字节，不运行目标、不删除已有历史。"""
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import hashlib
import importlib.util
import json
import unittest
import uuid

ROOT=Path(__file__).resolve().parents[3]
SPEC=importlib.util.spec_from_file_location('d121_version_store',ROOT/'tools/maintenance/version_store.py')
module=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(module)
VersionStore=module.VersionStore


class VersionStoreCases(unittest.TestCase):
    def setUp(self):
        # 所有材料留存，失败后不依赖TemporaryDirectory析构清理原件。
        self.root=ROOT/'runtime/d121/version-store-unit-inputs'/uuid.uuid4().hex
        self.root.mkdir(parents=True)
        self.store=VersionStore(self.root/'vault');self.files={'pkg/a.py':b'VALUE = 1\n','README.md':b'benign data\n'}

    def first(self):return self.store.capture('v1',self.files)
    def ready(self):
        self.first();self.store.roles('native','v1',None,None)

    def mutate_manifest(self,fn):
        p=self.store._version_path('v1');value=module.unseal(p);fn(value);p.write_bytes(module.seal(value))

    def test_manifest_contains_exact_source_identity(self):
        value=self.first();self.assertEqual(value['version'],'v1');self.assertEqual(value['schema'],'version-store-manifest/1')
        self.assertEqual(value['files'],[{'path':p,'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()} for p,b in sorted(self.files.items())])

    def test_capture_writes_one_blob_per_unique_content(self):
        self.store.capture('v1',{'a':b'same','b':b'same'});self.assertEqual(len(list((self.store.vault/'blobs').rglob('*.blob'))),1)

    def test_two_versions_reuse_unchanged_content(self):
        self.first();self.store.capture('v2',self.files,parent='v1')
        self.assertEqual(len(list((self.store.vault/'blobs').rglob('*.blob'))),2)

    def test_repeat_capture_same_version_is_idempotent(self):
        a=self.first();before=list((self.store.vault/'versions').iterdir());self.assertEqual(a,self.first());self.assertEqual(before,list((self.store.vault/'versions').iterdir()))

    def test_existing_version_cannot_change_source(self):
        self.first()
        with self.assertRaises(ValueError):self.store.capture('v1',{'pkg/a.py':b'other'})
        self.assertEqual(self.store._get('v1')['files'][1]['sha256'],hashlib.sha256(self.files['pkg/a.py']).hexdigest())

    def test_existing_version_cannot_change_parent(self):
        self.first();self.store.capture('v0',{'a':b'a'})
        with self.assertRaises(ValueError):self.store.capture('v1',self.files,parent='v0')

    def test_unknown_parent_is_rejected(self):
        with self.assertRaises((OSError,ValueError)):self.store.capture('v2',self.files,parent='missing')

    def test_self_parent_is_rejected(self):
        with self.assertRaises(ValueError):self.store.capture('v1',self.files,parent='v1')

    def test_added_source_is_recorded_in_delta(self):
        self.first();v=self.store.capture('v2',{**self.files,'new.py':b'x'},parent='v1');self.assertEqual(v['changed_paths'],['new.py'])

    def test_modified_source_is_recorded_in_delta(self):
        old=self.first();v=self.store.capture('v2',{**self.files,'pkg/a.py':b'VALUE = 2\n'},parent='v1');self.assertEqual(v['changed_paths'],['pkg/a.py'])
        self.assertEqual(v['parent_sha256'],module.digest(module.encoded(old)))

    def test_removed_source_is_recorded_in_delta(self):
        self.first();v=self.store.capture('v2',{'README.md':self.files['README.md']},parent='v1');self.assertEqual(v['changed_paths'],['pkg/a.py'])

    def test_unknown_version_name_cannot_be_blank(self):
        with self.assertRaises(ValueError):self.store.capture('',self.files)

    def test_parent_manifest_change_invalidates_descendant(self):
        self.first();self.store.capture('v2',self.files,parent='v1');self.mutate_manifest(lambda v:v.update(changed_paths=[]))
        with self.assertRaises(ValueError):self.store._get('v2')

    def test_files_must_be_raw_bytes(self):
        with self.assertRaises(ValueError):self.store.capture('v1',{'a.py':'text'})

    def test_empty_snapshot_is_not_registered(self):
        with self.assertRaises(ValueError):self.store.capture('v1',{})

    def test_relative_paths_reject_escape_and_windows_devices(self):
        for name in ('../x','/x','C:/x','a\\b','a//b','a/./b','NUL.txt','a:stream','a.','a '):
            with self.subTest(name=name),self.assertRaises(ValueError):self.store.capture('v1',{name:b'x'})

    def test_case_insensitive_collision_is_rejected(self):
        with self.assertRaises(ValueError):self.store.capture('v1',{'A.py':b'a','a.py':b'b'})

    def test_file_and_child_path_collision_is_rejected(self):
        for files in ({'a':b'a','A/b':b'b'},{'a':b'a','a-foo':b'c','A/b':b'b'}):
            with self.subTest(files=list(files)),self.assertRaises(ValueError):self.store.capture('v1',files)

    def test_source_file_size_is_bounded(self):
        with patch.object(module,'MAX_FILE',2),self.assertRaises(ValueError):self.first()

    def test_source_total_size_is_bounded(self):
        with patch.object(module,'MAX_TOTAL',3),self.assertRaises(ValueError):self.first()

    def test_raw_blob_change_cannot_be_overwritten_by_capture(self):
        value=self.first();p=self.store._blob(value['files'][0]['sha256']);p.write_bytes(b'bad')
        with self.assertRaises(ValueError):self.first()
        self.assertEqual(p.read_bytes(),b'bad')

    def test_manifest_raw_bytes_change_is_rejected(self):
        self.first();p=self.store._version_path('v1');p.write_bytes(p.read_bytes()+b'\n')
        with self.assertRaises(ValueError):self.store._get('v1')

    def test_manifest_digest_change_is_rejected(self):
        self.first();p=self.store._version_path('v1');v=json.loads(p.read_bytes());v['sha256']='f'*64;p.write_bytes(module.encoded(v))
        with self.assertRaises(ValueError):self.store._get('v1')

    def test_manifest_unknown_field_is_rejected(self):
        self.first();self.mutate_manifest(lambda v:v.update(approved=True))
        with self.assertRaises(ValueError):self.store._get('v1')

    def test_role_registration_uses_exact_named_versions(self):
        for name in ('current','stable','rollback'):self.store.capture(name,self.files)
        v=self.store.roles('native','current','stable','rollback');self.assertEqual([v[k] for k in ('current','stable','rollback')],['current','stable','rollback'])

    def test_role_does_not_automatically_promote_latest_name(self):
        self.first();self.store.capture('v999',self.files);self.store.roles('native','v1','v1',None)
        self.assertEqual(self.store._roles('native')['stable'],'v1')

    def test_role_rejects_unknown_current(self):
        with self.assertRaises((OSError,ValueError)):self.store.roles('native','missing',None,None)

    def test_role_rejects_unknown_stable_or_rollback(self):
        self.first()
        for stable,rollback in (('missing',None),(None,'missing')):
            with self.subTest(stable=stable,rollback=rollback),self.assertRaises((OSError,ValueError)):
                self.store.roles('native','v1',stable,rollback)

    def test_role_rejects_client_approved_or_fourth_keyword(self):
        self.first()
        with self.assertRaises(TypeError):self.store.roles('native','v1',None,None,approved=True)

    def test_components_have_independent_role_records(self):
        self.first();self.store.capture('v2',self.files);self.store.roles('native','v1',None,None);self.store.roles('platform','v2',None,None)
        self.assertEqual(self.store._roles('native')['current'],'v1');self.assertEqual(self.store._roles('platform')['current'],'v2')

    def test_current_role_can_materialize(self):
        self.ready();out=self.root/'projection';r=self.store.materialize('native','v1',out)
        self.assertEqual(r['files'],2);self.assertFalse(r['source_execution']);self.assertEqual((out/'pkg/a.py').read_bytes(),self.files['pkg/a.py'])

    def test_stable_and_rollback_roles_can_materialize(self):
        for name in ('v1','v2','v3'):self.store.capture(name,self.files)
        self.store.roles('native','v3','v2','v1')
        for name in ('v2','v1'):self.store.materialize('native',name,self.root/name)

    def test_unregistered_version_cannot_materialize(self):
        self.ready();self.store.capture('other',self.files)
        with self.assertRaises(ValueError):self.store.materialize('native','other',self.root/'out')
        self.assertFalse((self.root/'out').exists())

    def test_BOM_CRLF_and_unicode_bytes_are_preserved(self):
        data=b'\xef\xbb\xbf# \xe4\xb8\xad\xe6\x96\x87\r\n'
        self.store.capture('v1',{'目录/说明.py':data});self.store.roles('native','v1',None,None);self.store.materialize('native','v1',self.root/'out')
        self.assertEqual((self.root/'out/目录/说明.py').read_bytes(),data)

    def test_same_destination_same_bytes_are_idempotent(self):
        self.ready();a=self.store.materialize('native','v1',self.root/'out');self.assertEqual(a,self.store.materialize('native','v1',self.root/'out'))

    def test_different_destination_bytes_are_not_overwritten(self):
        self.ready();out=self.root/'out';(out/'pkg').mkdir(parents=True);(out/'pkg/a.py').write_bytes(b'user data')
        with self.assertRaises(ValueError):self.store.materialize('native','v1',out)
        self.assertEqual((out/'pkg/a.py').read_bytes(),b'user data');self.assertFalse((out/'README.md').exists())

    def test_extra_destination_file_is_not_removed(self):
        self.ready();out=self.root/'out';out.mkdir();(out/'unrelated').write_bytes(b'user')
        with self.assertRaises(ValueError):self.store.materialize('native','v1',out)
        self.assertEqual((out/'unrelated').read_bytes(),b'user')

    def test_corrupt_blob_stops_before_any_projection(self):
        self.ready();v=self.store._get('v1');self.store._blob(v['files'][1]['sha256']).write_bytes(b'wrong')
        with self.assertRaises(ValueError):self.store.materialize('native','v1',self.root/'out')
        self.assertFalse((self.root/'out').exists())

    def test_vault_overlap_is_rejected(self):
        self.ready()
        with self.assertRaises(ValueError):self.store.materialize('native','v1',self.store.vault/'out')

    def test_duplicate_full_projection_destination_is_rejected(self):
        self.ready();self.store.materialize('native','v1',self.root/'out')
        with self.assertRaises(ValueError):self.store.materialize('native','v1',self.root/'duplicate')

    def test_fourth_projection_needs_external_archive(self):
        for name in ('v1','v2','v3','v4'):self.store.capture(name,self.files)
        self.store.roles('native','v3','v2','v1')
        for name in ('v1','v2','v3'):self.store.materialize('native',name,self.root/name)
        self.store.roles('native','v4','v3','v2')
        with self.assertRaises(ValueError):self.store.materialize('native','v4',self.root/'v4')
        self.assertTrue((self.root/'v1/pkg/a.py').exists());self.assertFalse((self.root/'v4').exists())

    def test_role_change_preserves_old_role_history(self):
        self.ready();self.store.capture('v2',self.files);self.store.roles('native','v2','v1',None)
        self.assertEqual(len(list((self.store.vault/'role-history').glob('*.json'))),1)

    def test_reparse_destination_is_rejected(self):
        self.ready();out=self.root/'out';out.mkdir();original=Path.lstat
        def fake(path,*args,**kwargs):
            observed=original(path,*args,**kwargs)
            return SimpleNamespace(st_mode=observed.st_mode,st_file_attributes=0x400) if path==out else observed
        with patch.object(Path,'lstat',fake),self.assertRaises(ValueError):self.store.materialize('native','v1',out)

    def test_reparse_vault_is_rejected(self):
        original=Path.lstat;target=self.store.vault
        def fake(path,*args,**kwargs):
            observed=original(path,*args,**kwargs)
            return SimpleNamespace(st_mode=observed.st_mode,st_file_attributes=0x400) if path==target else observed
        with patch.object(Path,'lstat',fake),self.assertRaises(ValueError):VersionStore(target)

    def test_metadata_read_limit_is_not_silently_ignored(self):
        self.first()
        with patch.object(module,'MAX_METADATA',8),self.assertRaises(ValueError):self.store._get('v1')
