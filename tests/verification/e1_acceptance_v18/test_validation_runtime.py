# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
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

    def reject(self, code, fn, *args, **kwargs):
        with self.assertRaises(ep.ProtocolError) as caught:fn(*args,**kwargs)
        self.assertEqual(caught.exception.code.value,code)

    def kernel(self,node,value,definitions=None):
        return sr._Compiler(definitions or {}).node(node)(value,'$')

    def test_v01_valid_job_unchanged_digest(self):
        value=case()['job'];record=ep.validate('se.engine_job_index/1',value)
        self.assertEqual(record.as_dict(),value)
        self.assertEqual(record.sha256,hashlib.sha256(ep.canonical_bytes(value)).hexdigest())

    def test_v02_warm_bool_integer_rejected(self):
        value=golden()['events'][0];ep.validate('se.worker_event/1',value)
        value['seq']=True
        self.reject('SCHEMA_INVALID',ep.validate,'se.worker_event/1',value)

    def test_v03_warm_missing_required_rejected(self):
        value=case()['job'];ep.validate('se.engine_job_index/1',value);del value['plan_ref']
        self.reject('SCHEMA_INVALID',ep.validate,'se.engine_job_index/1',value)

    def test_v04_warm_unknown_field_rejected(self):
        value=case()['job'];ep.validate('se.engine_job_index/1',value);value['extra']=1
        self.reject('SCHEMA_INVALID',ep.validate,'se.engine_job_index/1',value)

    def test_v05_nonnullable_null_rejected(self):
        value=case()['job'];value['policy_ref']=None
        self.reject('SCHEMA_INVALID',ep.validate,'se.engine_job_index/1',value)

    def test_v06_nullable_field_preserved(self):
        value=case()['job'];self.assertIsNone(value['plan_ref'])
        self.assertIsNone(ep.validate('se.engine_job_index/1',value)['plan_ref'])

    def test_v07_pattern_rejected(self):
        self.reject('SCHEMA_INVALID',self.kernel,{'type':'string','pattern':'^[a-z]+$'},'ABC')

    def test_v08_unsupported_vocabulary_rejected(self):
        self.reject('VERSION_UNSUPPORTED',sr._Compiler({}).node,{'unevaluatedProperties':False})

    def test_v09_remote_ref_rejected(self):
        self.reject('VERSION_UNSUPPORTED',sr._Compiler({}).node,{'$ref':'https://invalid.example/schema'})

    def test_v10_cycle_rejected_before_compile(self):
        self.reject('VERSION_UNSUPPORTED',sr._Compiler({'a':{'$ref':'#/$defs/a'}}).reference,'a')

    def test_v11_oneof_zero_rejected(self):
        self.reject('SCHEMA_INVALID',self.kernel,{'oneOf':[{'type':'integer'},{'type':'boolean'}]},'1')

    def test_v12_oneof_multiple_rejected(self):
        self.reject('SCHEMA_INVALID',self.kernel,{'oneOf':[{'type':'integer'},{'minimum':0}]},1)

    def test_v13_anyof_positive_and_negative(self):
        node={'anyOf':[{'type':'integer'},{'type':'boolean'}]}
        self.kernel(node,1);self.kernel(node,True)
        self.reject('SCHEMA_INVALID',self.kernel,node,'1')

    def test_v14_allof_constraints_retained(self):
        node={'allOf':[{'type':'integer'},{'minimum':2},{'maximum':3}]}
        self.kernel(node,2);self.reject('SCHEMA_INVALID',self.kernel,node,1)

    def test_v15_enum_and_const_strict_types(self):
        self.reject('SCHEMA_INVALID',self.kernel,{'enum':[1]},True)
        self.reject('SCHEMA_INVALID',self.kernel,{'const':True},1)

    def test_v16_unique_items_not_skipped(self):
        self.reject('SCHEMA_INVALID',self.kernel,{'type':'array','uniqueItems':True},[{'a':1},{'a':1}])
        self.kernel({'uniqueItems':True},[True,1])

    def test_v17_array_limits_retained(self):
        self.reject('SCHEMA_INVALID',self.kernel,{'minItems':2},[1])
        self.reject('SCHEMA_INVALID',self.kernel,{'maxItems':1},[1,2])

    def test_v18_string_limits_retained(self):
        self.reject('SCHEMA_INVALID',self.kernel,{'minLength':2},'a')
        self.reject('SCHEMA_INVALID',self.kernel,{'maxLength':1},'ab')

    def test_v19_integer_range_retained(self):
        self.reject('SCHEMA_INVALID',self.kernel,{'minimum':0},-1)
        self.reject('SCHEMA_INVALID',self.kernel,{'maximum':0},1)

    def test_v20_registry_index_tamper_rejected(self):
        sr._registry.cache_clear()
        try:
            with mock.patch.object(sr,'_read_schema_file',return_value=b'{}'):
                self.reject('ARTIFACT_INTEGRITY',sr.schema_catalog)
        finally:sr._registry.cache_clear()

    def test_v21_registry_bundle_tamper_rejected(self):
        original=sr._read_schema_file;sr._registry.cache_clear()
        def read(path,limit):
            raw=original(path,limit)
            return raw[:-1]+bytes([raw[-1]^1]) if path.name=='definitions.json' else raw
        try:
            with mock.patch.object(sr,'_read_schema_file',side_effect=read):
                self.reject('ARTIFACT_INTEGRITY',sr.schema_catalog)
        finally:sr._registry.cache_clear()

    def test_v22_failed_load_does_not_cache_success(self):
        sr._registry.cache_clear()
        with mock.patch.object(sr,'_read_schema_file',return_value=b'{}'):
            self.reject('ARTIFACT_INTEGRITY',sr.schema_catalog)
        self.assertEqual(sr._registry.cache_info().currsize,0)
        self.assertEqual(len(sr.schema_catalog()),41)

    def test_v23_exported_schema_copy_cannot_mutate_cache(self):
        before=sr.schema_document('se.engine_job_index/1')
        before['$defs'].clear()
        self.assertTrue(sr.schema_document('se.engine_job_index/1')['$defs'])
        sr.schema_catalog().clear()
        self.assertEqual(len(sr.schema_catalog()),41)
        ep.validate('se.engine_job_index/1',case()['job'])

    def test_v24_frozen_registry_and_records(self):
        index,_,validators=sr._registry()
        with self.assertRaises(TypeError):index['schemas']['x']={}
        with self.assertRaises(TypeError):validators['x']=lambda *_:None
        value=case()['job'];record=ep.validate('se.engine_job_index/1',value);value['job_id']='changed'
        self.assertNotEqual(record['job_id'],'changed')
        with self.assertRaises(TypeError):record.payload['job_id']='changed'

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

    def test_v26_unknown_schema_never_falls_back(self):
        self.reject('VERSION_UNSUPPORTED',ep.validate,'se.model_reply/1',{})

    def test_v27_unicode_scalar_positive_negative(self):
        for text in ('ASCII','\u0000','字节','\U0001f600','\uffff'):
            self.assertEqual(ep.loads_canonical(ep.canonical_bytes({'x':text})),{'x':text})
        for text in ('\ud800','\udfff','x\udbffy'):
            self.reject('SCHEMA_INVALID',ep.canonical_bytes,{'x':text})

    def test_v28_codec_domain_and_caps_retained(self):
        for value in ({'x':1.5},{'x':9007199254740992},{1:'x'}):
            self.reject('SCHEMA_INVALID',ep.canonical_bytes,value)
        self.reject('BUDGET_LIMIT',ep.canonical_bytes,{'x':'字'*6000})
        value=0
        for _ in range(34):value=[value]
        self.reject('BUDGET_LIMIT',ep.canonical_bytes,value)

    def test_v29_literal_bytes_unchanged(self):
        for row in load('canonical-vectors.json')['positive']:
            self.assertEqual(ep.canonical_bytes(row['value']),bytes.fromhex(row['expected_hex']))

    def test_v30_warmed_validator_checks_changed_data(self):
        value=case()['job'];ep.validate('se.engine_job_index/1',value)
        value['manifest_sha256']='not-a-hash'
        self.reject('SCHEMA_INVALID',ep.validate,'se.engine_job_index/1',value)

    def test_v31_definition_checked_once_input_checked_each_call(self):
        value=case()['job'];sr._registry();inputs=[];encoded=[]
        # Exercise nontrivial uniqueness. Singleton uniqueness is now proved
        # vacuously only after full owned-domain checks, not by re-encoding.
        another=copy.deepcopy(value['read_grants'][0]['source_refs'][0]);another['content_id']+='._second'
        value['read_grants'][0]['source_refs'].append(another)
        snapshot=sr._checked_snapshot_bytes;canonical=sr.canonical_bytes
        with mock.patch.object(sr,'_checked_snapshot_bytes',side_effect=lambda x,**kw:(inputs.append(x),snapshot(x,**kw))[1]), mock.patch.object(sr,'canonical_bytes',side_effect=lambda x,**kw:(encoded.append(x),canonical(x,**kw))[1]):
            ep.validate('se.engine_job_index/1',value)
            ep.validate('se.engine_job_index/1',value)
        self.assertEqual(len(inputs),2)
        self.assertTrue(all(x is value for x in inputs))
        self.assertFalse(any(x==self.definitions['engine_job_index'] for x in encoded))
        self.assertTrue(encoded)  # uniqueItems still checks nested input records.

    def test_v32_nested_ref_and_unknown_field_still_rejected(self):
        value=case()['job'];value['manifest_ref']['committed']=True
        self.reject('SCHEMA_INVALID',ep.validate,'se.engine_job_index/1',value)
