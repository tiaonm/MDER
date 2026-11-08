# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
# 公开身份正反例的纯检查源码；本轮不执行，夹具通过也不能替代真实原生Public100验收。
"""Eight pure identity guards; not substitutes for real native Public100."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import copy
import json
from pathlib import Path
from types import SimpleNamespace
import unittest

from . import public_identity as P
from . import receipts as R


# 实际导入正例与可变SimpleNamespace负例分开，冻结绑定原文件不被修改。
class PublicIdentityTests(unittest.TestCase):
    # 每项重建绑定及伪模块，防止上一项修改身份污染后一项。
    def setUp(self):
        self.root=Path(__file__).resolve().parents[3]
        self.binding=json.loads((self.root/'规划/冻结计划/D56_B1_public_package_binding_v1.json').read_bytes())
        self.subject=SimpleNamespace(__file__=str(working_path(self.root, 'engine_protocol/__init__.py')),
              __all__=tuple(self.binding['source_literal_exports']),PACKAGE_VERSION='0.1.0-rc1',
              PROTOCOL_VERSION='1.0.0-rc1',BASELINE_ID='B1-D56/1')

    # 正例使用实际公开模块，不只验证伪造的字段对象。
    def test_p01_actual_frozen_B1_import(self):
        import engine_protocol as ep
        proof=P.verify_public(ep,self.root,self.binding)
        self.assertEqual(proof['package'],'0.1.0-rc1')

    # 将工具版本冒充公开包版本必须拒绝。
    def test_p02_tool_version_is_not_public_version(self):
        self.subject.PACKAGE_VERSION=R.VERSION
        with self.assertRaises(R.ContractError):P.verify_public(self.subject,self.root,self.binding)

    # 版本字段相同也不能接受来自另一目录的模块。
    def test_p03_wrong_import_path(self):
        self.subject.__file__=str(self.root/'another/engine_protocol/__init__.py')
        with self.assertRaises(R.ContractError):P.verify_public(self.subject,self.root,self.binding)

    # 缺一个公开导出即契约不符，不只比较版本字符串。
    def test_p04_missing_export(self):
        self.subject.__all__=self.subject.__all__[:-1]
        with self.assertRaises(R.ContractError):P.verify_public(self.subject,self.root,self.binding)

    # 协议版本独立核对，不能由包版本代替。
    def test_p05_wrong_wire_version(self):
        self.subject.PROTOCOL_VERSION='1.1.0-rc1'
        with self.assertRaises(R.ContractError):P.verify_public(self.subject,self.root,self.binding)

    # 基线标识变化不能沿用原D56身份。
    def test_p06_wrong_baseline(self):
        self.subject.BASELINE_ID='B2-D75/1'
        with self.assertRaises(R.ContractError):P.verify_public(self.subject,self.root,self.binding)

    # 双边同时改成工具版本仍须失败，禁止自洽的错误绑定通过。
    def test_p07_binding_cannot_redefine_subject_to_tool(self):
        altered=copy.deepcopy(self.binding);altered['package_version']=R.VERSION
        self.subject.PACKAGE_VERSION=R.VERSION
        with self.assertRaises(R.ContractError):P.verify_public(self.subject,self.root,altered)

    # 缺身份字段保持拒绝，不从工具常量补值。
    def test_p08_missing_required_module_identity(self):
        del self.subject.PACKAGE_VERSION
        with self.assertRaises(R.ContractError):P.verify_public(self.subject,self.root,self.binding)
