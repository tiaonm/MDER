# 结构证明复用与codec边界的离线检查源码；这里只加注释，不运行测试或读取其冻结夹具。
"""24 current-byte proof/codec guards; no historical result may substitute for I/O."""
import copy
import hashlib
import inspect
import json
import unittest
from unittest import mock

import engine_protocol as ep
from engine_protocol import artifacts as A, schema_registry as S
from verification.engine_protocol_v2.support import case, golden, reader, artifact_context, plan, FIXTURES


# 复用只限已核的相同字节结构，不允许缓存结论替代当前I/O、摘要或作用域核对。
class StructuralReplayTests(unittest.TestCase):
    # 每项独立构造目录、上下文和原件读取器，见证状态不跨项复用。
    def setUp(self):
        self.c,self.g=case(),golden();self.directory=self.g['directories']['node']
        self.context=artifact_context(self.c,self.g);self.base=reader(self.g)

    # 除抛ProtocolError外还核精确错误码，防止任意异常误算拒绝通过。
    def reject(self,code,fn,*args,**kwargs):
        with self.assertRaises(ep.ProtocolError) as caught:fn(*args,**kwargs)
        self.assertEqual(caught.exception.code.value,code)

    # 统一调用内部目录验证入口，允许替换读取器和消费回调来隔离具体负例。
    def verify(self,replay,read=None,consume=None,directory=None):
        return A._verify_directory(directory or self.directory,read or self.base,self.context,
                                   consume=consume,replay=replay)

    # 命中结构缓存仍必须第二次读取每个成员，不能以缓存替代现场字节。
    def test_r01_same_bytes_still_read_twice(self):
        replay=A._StructuralReplay();calls=[]
        def read(path,limit):calls.append(path);return self.base(path,limit)
        first=self.verify(replay,read);second=self.verify(replay,read)
        self.assertEqual(first,second);self.assertEqual(len(calls),2*len(self.directory['members']))
        self.assertEqual(replay.hits,len(self.directory['members']))

    # 已有见证也不能接受第二次空读取。
    def test_r02_empty_second_read_rejected(self):
        replay=A._StructuralReplay();self.verify(replay)
        self.reject('ARTIFACT_INTEGRITY',self.verify,replay,lambda *_:b'')

    # 翻转当前字节须触发完整性失败，不沿用原见证。
    def test_r03_changed_second_bytes_rejected(self):
        replay=A._StructuralReplay();self.verify(replay)
        def changed(path,limit):
            raw=self.base(path,limit);return raw[:-2]+bytes([raw[-2]^1])+raw[-1:]
        self.reject('ARTIFACT_INTEGRITY',self.verify,replay,changed)

    # 新见证实例无历史命中，不能继承另一调用的检查状态。
    def test_r04_fresh_call_has_no_prior_witness(self):
        first=A._StructuralReplay();self.verify(first)
        second=A._StructuralReplay();self.verify(second)
        self.assertEqual(second.hits,0)

    # 零缓存预算只关闭复用，不关闭验证。
    def test_r05_disabled_cache_gets_full_checks(self):
        replay=A._StructuralReplay(max_bytes=0)
        self.verify(replay);self.verify(replay)
        self.assertEqual(replay.used_bytes,0);self.assertEqual(replay.hits,0)

    # 缓存预算拒绝越界、负数和布尔伪整数；零页容量不接纳缓存字节。
    def test_r06_byte_and_page_caps_enforced(self):
        for kwargs in ({'max_bytes':33554433},{'max_pages':257},{'max_bytes':True},{'max_pages':-1}):
            with self.subTest(kwargs=kwargs),self.assertRaises(ValueError):A._StructuralReplay(**kwargs)
        replay=A._StructuralReplay(max_pages=0);self.verify(replay)
        self.assertEqual(replay.used_bytes,0)

    # 结构复用是内部优化，不将放松检查的开关暴露为公开参数。
    def test_r07_public_api_has_no_replay_switch(self):
        self.assertNotIn('replay',inspect.signature(ep.verify_directory).parameters)
        self.assertNotIn('replay',inspect.signature(ep.verify_fact_projection).parameters)

    # 消费者改动解析行不得污染下一次读取；缓存只保存不可变bytes。
    def test_r08_parsed_rows_are_not_cached_or_shared(self):
        replay=A._StructuralReplay();seen=[]
        self.verify(replay,consume=lambda row:row.update(name='modified consumer value'))
        self.verify(replay,consume=lambda row:seen.append(row.get('name')))
        self.assertNotIn('modified consumer value',seen)
        self.assertTrue(all(type(raw) is bytes for raw in replay._checked.values()))

    # 类型、路径、schema、记录数与摘要都参与缓存键，不只按路径复用。
    def test_r09_kind_and_metadata_are_in_key(self):
        member=self.directory['members'][0]
        self.assertNotEqual(A._StructuralReplay.key('node',member),A._StructuralReplay.key('edge',member))
        for key,value in [('path','out/other'),('record_schema','se.edge_record/1'),('records',0),('sha256','0'*64)]:
            self.assertNotEqual(A._StructuralReplay.key('node',member),A._StructuralReplay.key('node',{**member,key:value}))

    # 改声明记录数即拒绝，不能用先前解析数补当前不符。
    def test_r10_actual_record_count_checked_on_replay(self):
        replay=A._StructuralReplay();self.verify(replay);bad=copy.deepcopy(self.directory)
        bad['members'][0]['records']+=1
        self.reject('ARTIFACT_INTEGRITY',self.verify,replay,directory=bad)

    # 目录键范围仍须与当前原件一致。
    def test_r11_key_range_checked_on_replay(self):
        replay=A._StructuralReplay();self.verify(replay);bad=copy.deepcopy(self.directory)
        bad['members'][0]['first_key']='n.not-the-first'
        self.reject('ARTIFACT_INTEGRITY',self.verify,replay,directory=bad)

    # 见证存在也不能跨工作区使用。
    def test_r12_scope_checked_even_with_witness(self):
        replay=A._StructuralReplay();self.verify(replay);bad=copy.deepcopy(self.directory)
        bad['workspace_id']='w.other'
        self.reject('SCOPE_MISMATCH',self.verify,replay,directory=bad)

    # 用包装计数确认缓存命中时仍实际调用摘要函数。
    def test_r13_hash_checked_even_on_cache_hit(self):
        replay=A._StructuralReplay();self.verify(replay)
        with mock.patch.object(A,'sha256_bytes',wraps=A.sha256_bytes) as digest:
            self.verify(replay)
            self.assertGreaterEqual(digest.call_count,len(self.directory['members']))

    # 缓存容不下成员时完整走检查，后续空读取仍拒绝。
    def test_r14_oversized_cache_never_admits_bytes(self):
        replay=A._StructuralReplay(max_bytes=1)
        self.verify(replay);self.assertFalse(replay._checked)
        self.reject('ARTIFACT_INTEGRITY',self.verify,replay,lambda *_:b'')

    # 首轮完整schema检查，次轮同字节可复用结构证明，但不省略当前字节核对。
    def test_r15_full_schema_first_pass_and_byte_proof_second(self):
        replay=A._StructuralReplay()
        with mock.patch.object(A,'_decode_owned_record',wraps=A._decode_owned_record) as decode:
            self.verify(replay);first=decode.call_count
            self.verify(replay)
            self.assertGreater(first,0);self.assertEqual(decode.call_count,first)
        self.assertGreater(replay.hits,0)

    # 即使同时更新长度和SHA，新增非canonical空格也不能借旧见证通过。
    def test_r16_no_replay_can_cover_noncanonical_new_bytes(self):
        replay=A._StructuralReplay();self.verify(replay)
        member=copy.deepcopy(self.directory['members'][0]);raw=self.base(member['path'],member['bytes'])
        changed=raw.replace(b':',b': ',1)
        member.update(bytes=len(changed),sha256=hashlib.sha256(changed).hexdigest())
        self.reject('SCHEMA_INVALID',list,A._page_rows(member,changed,'node',replay))

    # 公开decode绑定原字节摘要且返回不可变payload，不能在核后改字段。
    def test_r17_public_decode_same_immutable_payload_digest(self):
        value=self.c['job'];raw=ep.canonical_bytes(value)
        record=ep.decode('se.engine_job_index/1',raw)
        self.assertEqual(record.as_dict(),value);self.assertEqual(record.sha256,hashlib.sha256(raw).hexdigest())
        with self.assertRaises(TypeError):record.payload['job_id']='bad'

    # 语义相同但非canonical的JSON仍须拒绝。
    def test_r18_decode_rejects_noncanonical_input(self):
        value=self.c['job'];raw=json.dumps(value,ensure_ascii=False).encode()
        self.reject('SCHEMA_INVALID',ep.decode,'se.engine_job_index/1',raw)

    # canonical编码不代替schema，未知字段仍拒绝。
    def test_r19_decode_still_checks_full_schema(self):
        value=self.c['job'];value['extra']=1
        self.reject('SCHEMA_INVALID',ep.decode,'se.engine_job_index/1',ep.canonical_bytes(value))

    # 嵌套整数位不能接受Python的bool子类型。
    def test_r20_decode_still_checks_nested_boolean_type(self):
        value=self.g['events'][0];value['seq']=True
        self.reject('SCHEMA_INVALID',ep.decode,'se.worker_event/1',ep.canonical_bytes(value))

    # 合法页须与明确排序、紧凑分隔及逐行换行的预期字节完全相同。
    def test_r21_encode_page_valid_bytes_unchanged(self):
        rows=self.g['records']['node']
        expected=b''.join(json.dumps(row,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()+b'\n' for row in rows)
        self.assertEqual(ep.encode_page('node',rows),expected)

    # 编码器也要核记录内容，不能只序列化无效位置字段。
    def test_r22_encode_page_invalid_record_rejected(self):
        rows=self.g['records']['node'];rows[-1]['origin']['span']['start_byte']=True
        self.reject('SCHEMA_INVALID',ep.encode_page,'node',rows)

    # 字节上限须先于解析生效，预算参数本身也拒绝bool。
    def test_r23_decode_caps_before_parsing(self):
        self.reject('BUDGET_LIMIT',ep.decode,'se.engine_job_index/1',b'{}',max_bytes=1)
        self.reject('SCHEMA_INVALID',ep.decode,'se.engine_job_index/1',b'{}',max_bytes=True)

    # 完整事实投影的新调用不能用前次成功掩盖本次空I/O。
    def test_r24_fact_projection_does_not_reuse_witness_across_calls(self):
        args=(self.g['header'],self.g['directories'])
        kwargs={'manifest':self.c['manifest'],
                'sources':{'sample.py':(FIXTURES/'sources/sample.py').read_bytes()},
                'coverage':self.g['coverage'],'plan':plan(self.c)}
        first=ep.verify_fact_projection(*args,self.base,self.context,**kwargs)
        self.assertTrue(first)
        self.reject('ARTIFACT_INTEGRITY',ep.verify_fact_projection,*args,lambda *_:b'',self.context,**kwargs)
