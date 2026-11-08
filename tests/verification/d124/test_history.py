"""D124旧历史清单兼容正负例；只读取原创小文件，不运行任何产品任务。"""
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch
import hashlib
import os
import unittest
import uuid

from verification.d124 import history

ROOT=Path(__file__).resolve().parents[3]


class HistoryChecks(unittest.TestCase):
    def setUp(self):
        # 每方法保留独立小材料，失败后不清除；不触碰真实旧结果。
        self.root=ROOT/'runtime/d124/history-unit-inputs'/uuid.uuid4().hex
        self.root.mkdir(parents=True)
        self.raw=b'original retained evidence\n'
        self.name='runtime/old/context.json'
        self.path=self.root/self.name;self.path.parent.mkdir(parents=True);self.path.write_bytes(self.raw)
        self.legacy={'path':self.name,'sha256':hashlib.sha256(self.raw).hexdigest()}

    def check(self,rows=None):
        return history.verify_originals(self.root,[self.legacy]if rows is None else rows)

    def rejected(self,rows):
        with self.assertRaises((ValueError,FileNotFoundError)):self.check(rows)

    def test_legacy_sha_only_manifest_is_supported(self):
        result=self.check()
        self.assertTrue(result['verified']);self.assertEqual(result['files'],1)
        self.assertEqual(result['legacy_sha_only'],1);self.assertEqual(result['size_and_sha'],0)
        self.assertEqual(result['observations'][0],{'path':self.name,'actual_bytes':len(self.raw),
            'sha256':self.legacy['sha256'],'size_declared':False})

    def test_modern_size_and_sha_manifest_is_supported(self):
        result=self.check([{**self.legacy,'bytes':len(self.raw)}])
        self.assertEqual(result['legacy_sha_only'],0);self.assertEqual(result['size_and_sha'],1)
        self.assertTrue(result['observations'][0]['size_declared'])

    def test_legacy_does_not_gain_fabricated_expected_size(self):
        original=deepcopy(self.legacy);before=self.path.read_bytes();self.check()
        self.assertEqual(self.legacy,original);self.assertNotIn('bytes',self.legacy)
        self.assertEqual(self.path.read_bytes(),before)

    def test_mixed_formats_count_separately(self):
        other=self.root/'another.txt';other.write_bytes(b'another original')
        result=self.check([self.legacy,{'path':'another.txt','bytes':other.stat().st_size,
                                       'sha256':hashlib.sha256(other.read_bytes()).hexdigest()}])
        self.assertEqual((result['files'],result['legacy_sha_only'],result['size_and_sha']),(2,1,1))

    def test_real_old_record_shape_replayed_with_original_small_bytes(self):
        # 复放D117的path/sha256两字段形状，不借其真实秘密正文充作测试资料。
        name='runtime/security/ai/v1/workspace/aij-original/context.json'
        path=self.root/name;path.parent.mkdir(parents=True);raw=b'{"fixture":true}\n';path.write_bytes(raw)
        result=self.check([{'path':name,'sha256':hashlib.sha256(raw).hexdigest()}])
        self.assertTrue(result['verified']);self.assertFalse(result['observations'][0]['size_declared'])

    def test_wrong_modern_size_rejected_even_with_correct_sha(self):
        self.rejected([{**self.legacy,'bytes':len(self.raw)+1}])

    def test_changed_legacy_file_rejected(self):
        self.path.write_bytes(b'changed retained material\n');self.rejected([self.legacy])

    def test_missing_sha_rejected(self):self.rejected([{'path':self.name}])

    def test_unrecognized_row_field_rejected(self):self.rejected([{**self.legacy,'status':'passed'}])

    def test_missing_path_rejected(self):self.rejected([{'sha256':self.legacy['sha256']}])

    def test_empty_manifest_not_success(self):self.rejected([])

    def test_duplicate_path_rejected(self):self.rejected([self.legacy,deepcopy(self.legacy)])

    def test_case_alias_duplicate_rejected(self):
        self.rejected([self.legacy,{**self.legacy,'path':self.name.upper()}])

    def test_boolean_size_is_not_integer(self):self.rejected([{**self.legacy,'bytes':True}])

    def test_negative_size_rejected(self):self.rejected([{**self.legacy,'bytes':-1}])

    def test_nan_size_rejected(self):self.rejected([{**self.legacy,'bytes':float('nan')}])

    def test_parent_traversal_rejected(self):self.rejected([{**self.legacy,'path':'../outside.json'}])

    def test_drive_absolute_path_rejected(self):self.rejected([{**self.legacy,'path':'C:/outside.json'}])

    def test_backslash_alias_rejected(self):self.rejected([{**self.legacy,'path':self.name.replace('/','\\')}])

    def test_missing_original_rejected(self):self.rejected([{**self.legacy,'path':'missing.json'}])

    def test_reparse_ancestor_rejected(self):
        original=Path.lstat;folder=self.path.parent
        class ReparseStat:
            def __init__(self,base):self.base=base;self.st_file_attributes=getattr(base,'st_file_attributes',0)|1024
            def __getattr__(self,key):return getattr(self.base,key)
        def lstat(path,*args,**kwargs):
            row=original(path,*args,**kwargs)
            return ReparseStat(row)if Path(path)==folder else row
        with patch.object(Path,'lstat',lstat):self.rejected([self.legacy])

    def test_mid_read_metadata_change_rejected_even_when_sha_matches(self):
        original=Path.open;target=self.path;stamp=target.stat();changed=[]
        class ChangedReader:
            def __init__(self,handle):self.handle=handle
            def __enter__(self):return self
            def __exit__(self,*args):return self.handle.__exit__(*args)
            def read(self,*args,**kwargs):
                data=self.handle.read(*args,**kwargs)
                if data and not changed:
                    os.utime(target,ns=(stamp.st_atime_ns,stamp.st_mtime_ns+1_000_000_000));changed.append(True)
                return data
            def __getattr__(self,key):return getattr(self.handle,key)
        def opened(path,mode='r',*args,**kwargs):
            file=original(path,mode,*args,**kwargs)
            return ChangedReader(file)if Path(path)==target and mode=='rb'else file
        with patch.object(Path,'open',opened):self.rejected([self.legacy])
        self.assertTrue(changed)


if __name__=='__main__':unittest.main()
