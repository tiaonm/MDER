# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Eight pure identity guards; not substitutes for real native Public100."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import copy
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock

from . import public_identity as P
from . import receipts as R


class PublicIdentityTests(unittest.TestCase):
    def setUp(self):
        self.root=Path(__file__).resolve().parents[3]
        self.binding=json.loads((self.root/'规划/冻结计划/D56_B1_public_package_binding_v1.json').read_bytes())
        self.subject=SimpleNamespace(__file__=str(working_path(self.root, 'engine_protocol/__init__.py')),
              __all__=tuple(self.binding['source_literal_exports']),PACKAGE_VERSION='0.1.0-rc1',
              PROTOCOL_VERSION='1.0.0-rc1',BASELINE_ID='B1-D56/1')

    def test_p01_actual_frozen_B1_import(self):
        import engine_protocol as ep
        proof=P.verify_public(ep,self.root,self.binding)
        self.assertEqual(proof['package'],'0.1.0-rc1')

    def test_p02_tool_version_is_not_public_version(self):
        self.subject.PACKAGE_VERSION=R.VERSION
        with self.assertRaises(R.ContractError):P.verify_public(self.subject,self.root,self.binding)

    def test_p03_wrong_import_path(self):
        self.subject.__file__=str(self.root/'another/engine_protocol/__init__.py')
        with self.assertRaises(R.ContractError):P.verify_public(self.subject,self.root,self.binding)

    def test_p04_missing_export(self):
        self.subject.__all__=self.subject.__all__[:-1]
        with self.assertRaises(R.ContractError):P.verify_public(self.subject,self.root,self.binding)

    def test_p05_wrong_wire_version(self):
        self.subject.PROTOCOL_VERSION='1.1.0-rc1'
        with self.assertRaises(R.ContractError):P.verify_public(self.subject,self.root,self.binding)

    def test_p06_wrong_baseline(self):
        self.subject.BASELINE_ID='B2-D75/1'
        with self.assertRaises(R.ContractError):P.verify_public(self.subject,self.root,self.binding)

    def test_p07_binding_cannot_redefine_subject_to_tool(self):
        altered=copy.deepcopy(self.binding);altered['package_version']=R.VERSION
        self.subject.PACKAGE_VERSION=R.VERSION
        with self.assertRaises(R.ContractError):P.verify_public(self.subject,self.root,altered)

    def test_p08_missing_required_module_identity(self):
        del self.subject.PACKAGE_VERSION
        with self.assertRaises(R.ContractError):P.verify_public(self.subject,self.root,self.binding)

    def test_p09_new_runtime_is_not_original_D56_byte_grade(self):
        import engine_protocol as ep
        proof=P.verify_public(ep,self.root,self.binding)
        self.assertEqual(proof['runtime_implementation_artifact'],'e1-runtimeperf/0.1.0-rc8')
        self.assertFalse(proof['original_D56_implementation_bytes'])

    def test_p10_changed_public_source_cannot_pass_identity(self):
        import engine_protocol as ep
        original=R.file_ref
        def changed(root,name):
            result=original(root,name)
            return {**result,'sha256':'0'*64} if name=='engine_protocol/canonical.py' else result
        with mock.patch.object(R,'file_ref',side_effect=changed):
            with self.assertRaises(R.ContractError):P.verify_public(ep,self.root,self.binding)
