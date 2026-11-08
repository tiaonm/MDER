# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
# 优化防回归用例依赖准确旧codec与投影新实现；本轮只注释，不执行exec、测试或读取模型。
"""16 optimization guards: exact old byte semantics and context checks retained."""
import ast
import hashlib
import json
from pathlib import Path
import random
from typing import Any
import unittest
from unittest import mock

import engine_protocol as ep
from engine_protocol import canonical as codec, schema_registry as sr
from verification.engine_protocol_v2.support import case, golden, fact_check


# 对比旧字节语义，同时保留结构／上下文拒绝检查；性能优化不能换弱校验求快。
class FastCodecTests(unittest.TestCase):
    # 执行用例时先核固定legacy源码SHA，仅提取具名旧函数作参考；不是执行目标源码。
    @classmethod
    def setUpClass(cls):
        root=Path(__file__).resolve().parents[3]
        raw=(root/'revision-baselines/engine_protocol/canonical.py').read_bytes()
        if hashlib.sha256(raw).hexdigest()!='191471b45eb1dd2f5058dce59c4be05465eaf26d6b1bcc25baa24ed06964ba85':
            raise RuntimeError('pinned legacy canonical oracle required')
        names={'_string','_walk','canonical_bytes','_preflight'}
        nodes=[x for x in ast.parse(raw).body if isinstance(x,ast.FunctionDef) and x.name in names]
        ns={'Any':Any,'json':json,'E':ep.ErrorCode,'fail':sr.fail,
            'MAX_DEPTH':32,'MAX_SAFE_INTEGER':9007199254740991,'MAX_TEXT_BYTES':16384,'MAX_MANIFEST_BYTES':16777216}
        exec(compile(ast.Module(body=nodes,type_ignores=[]),'pinned-legacy-codec','exec'),ns)
        cls.old_preflight=staticmethod(ns['_preflight']);cls.old_encode=staticmethod(ns['canonical_bytes'])

    # 断言准确协议错误码，避免任意运行错误被计成预期拒绝。
    def reject(self,code,fn,*args,**kwargs):
        with self.assertRaises(ep.ProtocolError) as caught:fn(*args,**kwargs)
        self.assertEqual(caught.exception.code.value,code)

    # ASCII文本预算边界一字节都不能放宽。
    def test_c01_ascii_limit_exact(self):
        self.assertEqual(ep.canonical_bytes('x'*16384),self.old_encode('x'*16384))
        self.reject('BUDGET_LIMIT',ep.canonical_bytes,'x'*16385)

    # 中文仍按UTF-8字节计量，不按字符数套ASCII限额。
    def test_c02_unicode_byte_limit_exact(self):
        self.assertEqual(ep.canonical_bytes('字'*5461),self.old_encode('字'*5461))
        self.reject('BUDGET_LIMIT',ep.canonical_bytes,'字'*5462)

    # 反斜杠／引号／括号及Unicode组合必须正确区分字符串边界。
    def test_c03_escape_automaton_valid_values(self):
        for text in ('\\','"','\\"','\\\\"','[{}]','a\\[b','\\\\\\"[', '\n\t字😀'):
            raw=json.dumps({'x':text},ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()
            self.assertEqual(ep.loads_canonical(raw),{'x':text})

    # 字符串里的大量括号不是JSON结构嵌套。
    def test_c04_quoted_brackets_not_depth(self):
        raw=ep.canonical_bytes({'x':'['*2000+'}'*2000})
        self.assertEqual(ep.loads_canonical(raw)['x'],'['*2000+'}'*2000)

    # 超深流必须在调用JSON解析器前拒绝，不依赖解析器先耗资源报错。
    def test_c05_depth_checked_before_json_parser(self):
        with mock.patch.object(codec.json,'loads',side_effect=AssertionError('parser must not run')):
            self.reject('BUDGET_LIMIT',ep.loads_canonical,b'['*33+b'0'+b']'*33)

    # 结构未平衡结束不得继续解析为正常控制流。
    def test_c06_unbalanced_close_rejected(self):
        self.reject('SCHEMA_INVALID',ep.loads_canonical,b']}')

    # 固定随机种子对旧／新预检器做差分，错误码及继续解析语义都须一致。
    def test_c07_depth_lexer_differential(self):
        rnd=random.Random(87);alphabet=b'"\\[]{} abc012\n\t'
        vectors=[b'['*n+b'0'+b']'*n for n in (0,1,31,32,33)]
        vectors += [bytes(rnd.choice(alphabet) for _ in range(rnd.randrange(1,200))) for _ in range(512)]
        for n,raw in enumerate(vectors):
            outcomes=[]
            for fn in (self.old_preflight,codec._preflight):
                try:fn(raw)
                except ep.ProtocolError as error:outcomes.append(error.code.value)
                else:outcomes.append('continue_to_parser')
            with self.subTest(vector=n):self.assertEqual(outcomes[0],outcomes[1])

    # 新私有快照与旧规范编码字节一致，不只比较解析对象相等。
    def test_c08_snapshot_bytes_equal_legacy(self):
        for value in (None,True,0,-1,'x','字😀',[],{},case()['job'],golden()['header']):
            private,raw=codec._checked_snapshot_bytes(value,max_bytes=16777216)
            self.assertEqual(private,value);self.assertEqual(raw,self.old_encode(value))

    # 纯$ref可复用编译器，但原定义约束仍必须有效。
    def test_c09_bare_ref_reuses_same_constraints(self):
        compiler=sr._Compiler({'x':{'type':'integer','minimum':2}})
        self.assertIs(compiler.node({'$ref':'#/$defs/x'}),compiler.reference('x'))
        self.reject('SCHEMA_INVALID',compiler.reference('x'),1,'$')

    # $ref旁的maximum等兄弟约束不能被复用优化忽略。
    def test_c10_ref_sibling_constraints_not_dropped(self):
        validator=sr._Compiler({'x':{'type':'integer','minimum':2}}).node({'$ref':'#/$defs/x','maximum':3})
        validator(2,'$');self.reject('SCHEMA_INVALID',validator,1,'$');self.reject('SCHEMA_INVALID',validator,4,'$')

    # 引用包装器自己的默认长度限额不能被宽松子定义覆盖。
    def test_c11_ref_wrapper_default_caps_not_dropped(self):
        definitions={'x':{'type':'string','maxLength':20000}}
        compiler=sr._Compiler(definitions);parent=compiler.node({'$ref':'#/$defs/x'})
        self.assertIsNot(parent,compiler.reference('x'))
        compiler.reference('x')('x'*18000,'$')
        self.reject('SCHEMA_INVALID',parent,'x'*18000,'$')

    # 输入方后续改嵌套字典不能污染已取得的私有快照与规范字节。
    def test_c12_owned_snapshot_not_caller_alias(self):
        value={'a':[{'b':'original'}]};private,raw=codec._checked_snapshot_bytes(value,max_bytes=1024)
        value['a'][0]['b']='changed'
        self.assertEqual(private,{'a':[{'b':'original'}]})
        self.assertEqual(raw,self.old_encode(private))

    # 父记录仍须验证嵌套位置类型，bool不得作字节偏移。
    def test_c13_parent_record_rejects_invalid_origin_schema(self):
        c,g=case(),golden();rows=g['records']['node'];rows[-1]['origin']['span']['start_byte']=True
        self.reject('SCHEMA_INVALID',fact_check,c,g,{'node':rows})

    # 嵌套未知字段也需拒绝，不只核父级已知键。
    def test_c14_parent_record_rejects_unknown_nested_field(self):
        c,g=case(),golden();rows=g['records']['node'];rows[-1]['origin']['span']['extra']=1
        self.reject('SCHEMA_INVALID',fact_check,c,g,{'node':rows})

    # 结构合法的错误列号仍需上下文位置拒绝。
    def test_c15_contextual_position_not_removed(self):
        c,g=case(),golden();rows=g['records']['node'];rows[-1]['origin']['span']['start_column_byte']=1
        self.reject('POSITION_INVALID',fact_check,c,g,{'node':rows})

    # 目标ID不存在仍应ARTIFACT_INTEGRITY，不能因codec优化跳过图引用闭包。
    def test_c16_contextual_reference_not_removed(self):
        c,g=case(),golden();rows=g['records']['edge'];rows[0]['target_ids']=['n.missing']
        self.reject('ARTIFACT_INTEGRITY',fact_check,c,g,{'edge':rows})
