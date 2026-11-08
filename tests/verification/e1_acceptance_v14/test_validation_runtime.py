# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
# 校验器编译优化的独立差分与负例源码；旧约束oracle按字节固定，本轮不载入或执行。
"""32 runtime optimization contracts; original D56/D58 tests and oracles untouched."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import ast
import copy
import hashlib
import json
from pathlib import Path
from typing import Any
import unittest
from unittest import mock

import engine_protocol as ep
from engine_protocol import schema_registry as sr
from verification.engine_protocol_v2.support import case, golden, load


class ValidationRuntimeTests(unittest.TestCase):
    # 先核旧schema_registry原字节，再只抽取三段旧函数到独立测试命名空间；不替换生产sys.modules。
    @classmethod
    def setUpClass(cls):
        root=Path(__file__).resolve().parents[3]
        p=root/'revision-baselines/engine_protocol/schema_registry.py'
        raw=p.read_bytes()
        if hashlib.sha256(raw).hexdigest()!='9ada9bfb974d70c255dde790c0bd441d3acd99bab379b5ce8cbae2a91669fc45':
            raise RuntimeError('actual unchanged legacy constraint oracle required')
        # A test-only independent namespace for the three exact old evaluator
        # functions, not sys.modules replacement or a production implementation.
        tree=ast.parse(raw)
        wanted={'_eq','_type','_validate'}
        nodes=[x for x in tree.body if isinstance(x,ast.FunctionDef) and x.name in wanted]
        if {x.name for x in nodes}!=wanted:raise RuntimeError('legacy kernel incomplete')
        ns={'Any':Any,'_KEYWORDS':sr._KEYWORDS,'E':ep.ErrorCode,'fail':sr.fail,
            'ProtocolError':ep.ProtocolError,'canonical_bytes':ep.canonical_bytes,'re':sr.re}
        exec(compile(ast.Module(body=nodes,type_ignores=[]),'pinned-legacy-evaluator','exec'),ns)
        cls.legacy=staticmethod(ns['_validate'])
        cls.definitions=json.loads((working_path(root, 'engine_protocol/schemas/definitions.json')).read_bytes())['$defs']

    # 错误类型和精确协议码共同核对，避免任意失败冒充预期拒绝。
    def reject(self, code, fn, *args, **kwargs):
        with self.assertRaises(ep.ProtocolError) as caught:fn(*args,**kwargs)
        self.assertEqual(caught.exception.code.value,code)

    # 直接编译具名schema节点，隔离输入求值与整个登记加载流程。
    def kernel(self,node,value,definitions=None):
        return sr._Compiler(definitions or {}).node(node)(value,'$')

    # 合法记录语义和canonical摘要同时保持，不只核能返回对象。
    def test_v01_valid_job_unchanged_digest(self):
        value=case()['job'];record=ep.validate('se.engine_job_index/1',value)
        self.assertEqual(record.as_dict(),value)
        self.assertEqual(record.sha256,hashlib.sha256(ep.canonical_bytes(value)).hexdigest())

    # 预热后仍检查每次输入类型，不能用缓存放过bool伪整数。
    def test_v02_warm_bool_integer_rejected(self):
        value=golden()['events'][0];ep.validate('se.worker_event/1',value)
        value['seq']=True
        self.reject('SCHEMA_INVALID',ep.validate,'se.worker_event/1',value)

    # 预热后删必需字段仍须拒绝。
    def test_v03_warm_missing_required_rejected(self):
        value=case()['job'];ep.validate('se.engine_job_index/1',value);del value['plan_ref']
        self.reject('SCHEMA_INVALID',ep.validate,'se.engine_job_index/1',value)

    # 预热后新增未知字段不能因schema已编译而跳检。
    def test_v04_warm_unknown_field_rejected(self):
        value=case()['job'];ep.validate('se.engine_job_index/1',value);value['extra']=1
        self.reject('SCHEMA_INVALID',ep.validate,'se.engine_job_index/1',value)

    # 不允许null的引用位不能被默认空值放宽。
    def test_v05_nonnullable_null_rejected(self):
        value=case()['job'];value['policy_ref']=None
        self.reject('SCHEMA_INVALID',ep.validate,'se.engine_job_index/1',value)

    # 合法null原样保存，不自动填一个引用。
    def test_v06_nullable_field_preserved(self):
        value=case()['job'];self.assertIsNone(value['plan_ref'])
        self.assertIsNone(ep.validate('se.engine_job_index/1',value)['plan_ref'])

    # 编译节点仍执行字符串正则约束。
    def test_v07_pattern_rejected(self):
        self.reject('SCHEMA_INVALID',self.kernel,{'type':'string','pattern':'^[a-z]+$'},'ABC')

    # 未知schema词汇拒绝，不静默忽略约束。
    def test_v08_unsupported_vocabulary_rejected(self):
        self.reject('VERSION_UNSUPPORTED',sr._Compiler({}).node,{'unevaluatedProperties':False})

    # 远端引用只作不支持输入，不发网络请求补schema。
    def test_v09_remote_ref_rejected(self):
        self.reject('VERSION_UNSUPPORTED',sr._Compiler({}).node,{'$ref':'https://invalid.example/schema'})

    # 循环本地引用在编译前拒绝，不能无限递归。
    def test_v10_cycle_rejected_before_compile(self):
        self.reject('VERSION_UNSUPPORTED',sr._Compiler({'a':{'$ref':'#/$defs/a'}}).reference,'a')

    # oneOf零匹配须失败。
    def test_v11_oneof_zero_rejected(self):
        self.reject('SCHEMA_INVALID',self.kernel,{'oneOf':[{'type':'integer'},{'type':'boolean'}]},'1')

    # oneOf多匹配须失败，不按anyOf处理。
    def test_v12_oneof_multiple_rejected(self):
        self.reject('SCHEMA_INVALID',self.kernel,{'oneOf':[{'type':'integer'},{'minimum':0}]},1)

    # anyOf接受至少一支，类型不符时仍拒绝。
    def test_v13_anyof_positive_and_negative(self):
        node={'anyOf':[{'type':'integer'},{'type':'boolean'}]}
        self.kernel(node,1);self.kernel(node,True)
        self.reject('SCHEMA_INVALID',self.kernel,node,'1')

    # allOf各限制须累计生效，不只用首分支。
    def test_v14_allof_constraints_retained(self):
        node={'allOf':[{'type':'integer'},{'minimum':2},{'maximum':3}]}
        self.kernel(node,2);self.reject('SCHEMA_INVALID',self.kernel,node,1)

    # 枚举和常量不混同bool与int。
    def test_v15_enum_and_const_strict_types(self):
        self.reject('SCHEMA_INVALID',self.kernel,{'enum':[1]},True)
        self.reject('SCHEMA_INVALID',self.kernel,{'const':True},1)

    # 对象重复拒绝；True与1是不同JSON值，不当作重复。
    def test_v16_unique_items_not_skipped(self):
        self.reject('SCHEMA_INVALID',self.kernel,{'type':'array','uniqueItems':True},[{'a':1},{'a':1}])
        self.kernel({'uniqueItems':True},[True,1])

    # 数组上下界分别核，编译优化不删除长度检查。
    def test_v17_array_limits_retained(self):
        self.reject('SCHEMA_INVALID',self.kernel,{'minItems':2},[1])
        self.reject('SCHEMA_INVALID',self.kernel,{'maxItems':1},[1,2])

    # 字符串最小／最大长度保留。
    def test_v18_string_limits_retained(self):
        self.reject('SCHEMA_INVALID',self.kernel,{'minLength':2},'a')
        self.reject('SCHEMA_INVALID',self.kernel,{'maxLength':1},'ab')

    # 整数最小／最大值保留。
    def test_v19_integer_range_retained(self):
        self.reject('SCHEMA_INVALID',self.kernel,{'minimum':0},-1)
        self.reject('SCHEMA_INVALID',self.kernel,{'maximum':0},1)

    # 模拟索引原字节错误后拒绝完整性，finally清缓存防污染后项。
    def test_v20_registry_index_tamper_rejected(self):
        sr._registry.cache_clear()
        try:
            with mock.patch.object(sr,'_read_schema_file',return_value=b'{}'):
                self.reject('ARTIFACT_INTEGRITY',sr.schema_catalog)
        finally:sr._registry.cache_clear()

    # 仅在读取返回值改定义包字节，实际冻结文件不写入。
    def test_v21_registry_bundle_tamper_rejected(self):
        original=sr._read_schema_file;sr._registry.cache_clear()
        def read(path,limit):
            raw=original(path,limit)
            return raw[:-1]+bytes([raw[-1]^1]) if path.name=='definitions.json' else raw
        try:
            with mock.patch.object(sr,'_read_schema_file',side_effect=read):
                self.reject('ARTIFACT_INTEGRITY',sr.schema_catalog)
        finally:sr._registry.cache_clear()

    # 失败加载不能缓存为成功；恢复真实读取后目录须完整。
    def test_v22_failed_load_does_not_cache_success(self):
        sr._registry.cache_clear()
        with mock.patch.object(sr,'_read_schema_file',return_value=b'{}'):
            self.reject('ARTIFACT_INTEGRITY',sr.schema_catalog)
        self.assertEqual(sr._registry.cache_info().currsize,0)
        self.assertEqual(len(sr.schema_catalog()),41)

    # 调用者清返回副本不应损坏内部schema或目录缓存。
    def test_v23_exported_schema_copy_cannot_mutate_cache(self):
        before=sr.schema_document('se.engine_job_index/1')
        before['$defs'].clear()
        self.assertTrue(sr.schema_document('se.engine_job_index/1')['$defs'])
        sr.schema_catalog().clear()
        self.assertEqual(len(sr.schema_catalog()),41)
        ep.validate('se.engine_job_index/1',case()['job'])

    # 内部登记表与返回payload只读，原输入后改也不能回写已验记录。
    def test_v24_frozen_registry_and_records(self):
        index,_,validators=sr._registry()
        with self.assertRaises(TypeError):index['schemas']['x']={}
        with self.assertRaises(TypeError):validators['x']=lambda *_:None
        value=case()['job'];record=ep.validate('se.engine_job_index/1',value);value['job_id']='changed'
        self.assertNotEqual(record['job_id'],'changed')
        with self.assertRaises(TypeError):record.payload['job_id']='changed'

    # 每个登记定义对同一候选值比较旧解释器与编译器错误码，不用新实现自证。
    def test_v25_differential_registered_definitions(self):
        values=[None,True,0,1,'x',[],{},*case().values(),*golden().values()]
        for schema_id,entry in sr.schema_catalog().items():
            definition=self.definitions[entry['definition']]
            compiled=sr._Compiler(self.definitions).node(definition)
            for n,value in enumerate(values):
                # Non-JSON fixture helper fields are not fed to a wire validator.
                if type(value) not in (dict,list,str,int,bool,type(None)):continue
                outcomes=[]
                for action in (lambda:self.legacy(definition,value,self.definitions,'$'),lambda:compiled(value,'$')):
                    try:action()
                    except ep.ProtocolError as error:outcomes.append(error.code.value)
                    else:outcomes.append('valid')
                with self.subTest(schema=schema_id,input=n):self.assertEqual(outcomes[0],outcomes[1])

    # 未登记schema拒绝，不回退宽松通用JSON验证。
    def test_v26_unknown_schema_never_falls_back(self):
        self.reject('VERSION_UNSUPPORTED',ep.validate,'se.model_reply/1',{})

    # 合法Unicode往返原样，孤立代理项严格拒绝。
    def test_v27_unicode_scalar_positive_negative(self):
        for text in ('ASCII','\u0000','字节','\U0001f600','\uffff'):
            self.assertEqual(ep.loads_canonical(ep.canonical_bytes({'x':text})),{'x':text})
        for text in ('\ud800','\udfff','x\udbffy'):
            self.reject('SCHEMA_INVALID',ep.canonical_bytes,{'x':text})

    # 浮点／超安全整数／非字符串键及字节／深度预算都保持拒绝边界。
    def test_v28_codec_domain_and_caps_retained(self):
        for value in ({'x':1.5},{'x':9007199254740992},{1:'x'}):
            self.reject('SCHEMA_INVALID',ep.canonical_bytes,value)
        self.reject('BUDGET_LIMIT',ep.canonical_bytes,{'x':'字'*6000})
        value=0
        for _ in range(34):value=[value]
        self.reject('BUDGET_LIMIT',ep.canonical_bytes,value)

    # 以固定canonical向量的十六进制原字节核编码输出。
    def test_v29_literal_bytes_unchanged(self):
        for row in load('canonical-vectors.json')['positive']:
            self.assertEqual(ep.canonical_bytes(row['value']),bytes.fromhex(row['expected_hex']))

    # 已预热的schema不能让后续坏摘要字段通过。
    def test_v30_warmed_validator_checks_changed_data(self):
        value=case()['job'];ep.validate('se.engine_job_index/1',value)
        value['manifest_sha256']='not-a-hash'
        self.reject('SCHEMA_INVALID',ep.validate,'se.engine_job_index/1',value)

    # schema可编译复用，但两次输入均须取快照；嵌套uniqueItems仍执行值比较。
    def test_v31_definition_checked_once_input_checked_each_call(self):
        value=case()['job'];sr._registry();inputs=[];encoded=[]
        snapshot=sr._checked_snapshot_bytes;canonical=sr.canonical_bytes
        with mock.patch.object(sr,'_checked_snapshot_bytes',side_effect=lambda x,**kw:(inputs.append(x),snapshot(x,**kw))[1]), mock.patch.object(sr,'canonical_bytes',side_effect=lambda x,**kw:(encoded.append(x),canonical(x,**kw))[1]):
            ep.validate('se.engine_job_index/1',value)
            ep.validate('se.engine_job_index/1',value)
        self.assertEqual(len(inputs),2)
        self.assertTrue(all(x is value for x in inputs))
        self.assertFalse(any(x==self.definitions['engine_job_index'] for x in encoded))
        self.assertTrue(encoded)  # uniqueItems still checks nested input records.

    # 嵌套引用中的未知字段同样拒绝，不只闭合根对象。
    def test_v32_nested_ref_and_unknown_field_still_rejected(self):
        value=case()['job'];value['manifest_ref']['committed']=True
        self.reject('SCHEMA_INVALID',ep.validate,'se.engine_job_index/1',value)
