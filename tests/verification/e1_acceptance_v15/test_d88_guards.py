# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
# 具名热路径修订的独立边界检查源码；这些工程断言不继承原100／80验收成绩，本轮不执行。
"""Forty independent guards for the approved D88 repair; not original100/80."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest
from unittest import mock

import engine_protocol as ep
from engine_protocol import facts as F, schema_registry as S
from security_engine import artifacts as W
from security_engine.limits import Budget, Interrupted
from verification.security_engine_v2 import support as H
from verification.engine_protocol_v2 import support as B
from . import receipts as R


# 构造当前工具／运行／套件绑定的逐行事件夹具，不读取旧成功事件作为本次结果。
def wire(seq,event,mid=None,payload=None):
    return json.dumps({'schema':R.EVENT_SCHEMA,'tool_version':R.VERSION,'run_id':'d88-fixture',
        'suite':'public100','seq':seq,'event':event,'method_id':mid,'payload':payload or {}},
        sort_keys=True,separators=(',',':')).encode()+b'\n'

# 先送精确单元分母和method_start，为期限负例建立同一接收时钟起点。
def ledger():
    value=R.EventLedger('d88-fixture','public100',['fixture.method'])
    value.feed(wire(1,'run_start',payload={'expected_count':1,
        'expected_ids_sha256':hashlib.sha256(b'["fixture.method"]').hexdigest()}),now=0)
    value.feed(wire(2,'method_start','fixture.method'),now=0)
    return value

# 将结果、结束与运行汇总拼在同一批字节，验证批量接收不能掩盖生产端超时。
def result_end(ms=1):
    return (wire(3,'method_result','fixture.method',{'status':'passed'})
           +wire(4,'method_end','fixture.method',{'elapsed_ms':ms})
           +wire(5,'run_result',payload={'status':'passed','tests_run':1}))


class DeadlineTests(unittest.TestCase):
    # 必须是METHOD_DEADLINE错误，任意解析异常不算期限门通过。
    def deadline(self,fn,*args,**kw):
        with self.assertRaises(R.ContractError) as caught:fn(*args,**kw)
        self.assertEqual(caught.exception.code,'METHOD_DEADLINE')

    # 精确5000毫秒与接收5秒的边界仍允许，不误拒上限本身。
    def test_d01_exact5000_positive(self):
        x=ledger();x.feed(result_end(5000),now=5)
        self.assertEqual(x.finish()['result']['status'],'passed')

    # 即使接收时钟尚早，生产方声明6820毫秒也必须拒绝，不能记通过行。
    def test_d02_batched6820_replay_rejected(self):
        x=ledger();self.deadline(x.feed,result_end(6820),now=0)
        self.assertEqual(x.rows,[]);self.assertTrue(x.fatal)

    # 结果接收超过5秒时，不信结果自身passed。
    def test_d03_late_receiver_result_rejected(self):
        x=ledger();self.deadline(x.feed,wire(3,'method_result','fixture.method',{'status':'passed'}),now=5.001)

    # 迟到subtest同受方法期限约束，不能仅核method_end。
    def test_d04_late_receiver_subtest_rejected(self):
        x=ledger();self.deadline(x.feed,wire(3,'subtest','fixture.method',{'status':'passed','id':'a'}),now=5.001)

    # 接收超时不能用自报1毫秒倒改为未超时。
    def test_d05_late_end_cannot_claim_short_duration(self):
        x=ledger();x.feed(wire(3,'method_result','fixture.method',{'status':'passed'}),now=1)
        self.deadline(x.feed,wire(4,'method_end','fixture.method',{'elapsed_ms':1}),now=5.001)

    # 期限失败锁存，后续倒退时钟／结束事件／finish都不能恢复通过。
    def test_d06_deadline_is_sticky(self):
        x=ledger();self.deadline(x.guard_time,5.001)
        self.deadline(x.feed,result_end(1),now=1)
        self.deadline(x.finish)

    # 耗时向上取整，超过边界的一微秒不能被截成5000。
    def test_d07_producer_ceil_not_truncate(self):
        self.assertEqual(R.method_elapsed_ms(0,5),5000)
        self.assertEqual(R.method_elapsed_ms(0,5.000001),5001)
        self.assertEqual(R.method_elapsed_ms(0,0),0)

    # 布尔、非有限值和倒退时间都拒绝，elapsed_ms也须严格整数。
    def test_d08_clock_and_type_negatives(self):
        for start,end in ((True,1),(0,float('nan')),(0,float('inf')),(1,0)):
            with self.subTest(start=start,end=end),self.assertRaises(R.ContractError):R.method_elapsed_ms(start,end)
        x=ledger()
        with self.assertRaises(R.ContractError):x.feed(wire(3,'method_end','fixture.method',{'elapsed_ms':True}),now=0)


class UnionTests(unittest.TestCase):
    # 直接编译具名schema节点后求值，隔离联合分支优化行为。
    def run_node(self,node,value,defs=None):S._Compiler(defs or {}).node(node)(value,'$')
    # 负例须返回schema错误，不以其他异常替代。
    def bad(self,node,value,defs=None):
        with self.assertRaises(ep.ProtocolError) as c:self.run_node(node,value,defs)
        self.assertEqual(c.exception.code,ep.ErrorCode.SCHEMA_INVALID)
    # 构造带必需标签、整数下限和未知字段拒绝的完整分支，不能只测标签。
    def branch(self,tag):
        return {'type':'object','required':['kind','n'],'additionalProperties':False,
                'properties':{'kind':{'const':tag},'n':{'type':'integer','minimum':1}}}

    # 互斥标签的两条合法分支均应保留。
    def test_u01_disjoint_tagged_positive(self):
        node={'oneOf':[self.branch('a'),self.branch('b')]}
        self.run_node(node,{'kind':'a','n':1});self.run_node(node,{'kind':'b','n':2})

    # 标签命中不省略bool／整数下限／未知字段检查。
    def test_u02_tag_match_never_skips_full_constraints(self):
        node={'oneOf':[self.branch('a'),self.branch('b')]}
        for value in ({'kind':'a','n':True},{'kind':'b','n':0},{'kind':'a','n':1,'extra':None}):
            with self.subTest(value=value):self.bad(node,value)

    # 缺标签、未知标签及非对象值不能被分支选择补造。
    def test_u03_missing_unknown_tag_rejected(self):
        node={'anyOf':[self.branch('a'),self.branch('b')]}
        for value in ({'n':1},{'kind':'c','n':1},None,[]):
            with self.subTest(value=value):self.bad(node,value)

    # oneOf两个分支同匹配仍须拒绝，不按首命中放行。
    def test_u04_ambiguous_oneof_still_rejected(self):
        self.bad({'oneOf':[self.branch('a'),self.branch('a')]},{'kind':'a','n':1})

    # 对象可为null时，不得按标签剪掉合法null分支。
    def test_u05_nullable_object_not_pruned(self):
        node={'oneOf':[{'type':['object','null'],'required':['kind'],
                'properties':{'kind':{'const':'a'}}},{'type':'integer'}]}
        self.run_node(node,None);self.run_node(node,1)

    # 标签非必需时空对象仍合法，标签索引不能擅自变必需。
    def test_u06_optional_tag_not_pruned(self):
        node={'anyOf':[{'type':'object','properties':{'kind':{'const':'a'}}},{'type':'integer'}]}
        self.run_node(node,{});self.bad(node,{'kind':'b'})

    # 引用旁同级约束与被引用约束同时执行。
    def test_u07_ref_sibling_constraints_still_applied(self):
        defs={'a':self.branch('a')}
        node={'anyOf':[{'$ref':'#/$defs/a','properties':{'n':{'minimum':2}}}]}
        self.run_node(node,{'kind':'a','n':2},defs);self.bad(node,{'kind':'a','n':1},defs)

    # 引用标签的bool与整数1须严格区分。
    def test_u08_strict_tag_types_and_referenced_guard(self):
        defs={'a':self.branch(True)};node={'oneOf':[{'$ref':'#/$defs/a'}]}
        self.run_node(node,{'kind':True,'n':1},defs);self.bad(node,{'kind':1,'n':1},defs)


class WriterTests(unittest.TestCase):
    # 每项新建内存stage及固定零时钟预算，不接真实文件生产环境。
    def setUp(self):
        self.c,self.g=B.case(),B.golden();self.stage=H.MemoryStage()
        self.writer=W.Writer(B.artifact_context(self.c,self.g),self.stage,Budget(clock=lambda:0))
        self.nodes=self.g['records']['node']
    # 经真实writer生成内存页及目录后再解析目录字节，核实际产物而不只核返回引用。
    def directory(self,rows,kind='node'):
        ref=self.writer.directory(kind,rows,self.g['header']['id'])
        return json.loads(self.stage.data[ref['relative_path']])

    # 逐页拼接必须与明确canonical逐行字节一致。
    def test_w01_actual_page_bytes_equal_original_literal(self):
        d=self.directory(self.nodes)
        expected=b''.join(json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode()+b'\n' for x in self.nodes)
        self.assertEqual(b''.join(self.stage.data[m['path']] for m in d['members']),expected)

    # 重复ID和逆序输入均拒绝，不由writer静默排序去重。
    def test_w02_order_and_duplicates_rejected(self):
        for rows in ([self.nodes[0],self.nodes[0]],list(reversed(self.nodes))):
            with self.subTest(rows=rows),self.assertRaises(ep.ProtocolError):self.directory(rows)

    # 未知字段须在任何stage成员写入前拒绝。
    def test_w03_full_schema_not_bypassed(self):
        row=copy.deepcopy(self.nodes[0]);row['unapproved_field']=True
        with self.assertRaises(ep.ProtocolError):self.directory([row])
        self.assertEqual(self.stage.data,{})

    # 生成器yield后改对象不能回写已经编码的那一行。
    def test_w04_generator_mutation_cannot_rewrite_prior_bytes(self):
        row=copy.deepcopy(self.nodes[0]);before=copy.deepcopy(row)
        def rows():
            yield row
            row['name']='changed after encode'
        d=self.directory(rows());actual=json.loads(self.stage.data[d['members'][0]['path']].splitlines()[0])
        self.assertEqual(actual,before)

    # 2001记录迫使分页，每页另核2000条／1MiB上限、真实行数和摘要。
    def test_w05_record_count_and_page_caps(self):
        rows=[{**copy.deepcopy(self.nodes[0]),'id':'n.%05d'%n} for n in range(2001)]
        d=self.directory(rows)
        self.assertEqual(d['record_count'],2001);self.assertGreaterEqual(d['member_count'],2)
        for m in d['members']:
            raw=self.stage.data[m['path']]
            self.assertLessEqual(m['records'],2000);self.assertLessEqual(len(raw),1048576)
            self.assertEqual(hashlib.sha256(raw).hexdigest(),m['sha256'])
            self.assertEqual(len(raw.splitlines()),m['records'])

    # 隔离编码器夹具核行预算包含LF，超限不得先写半页。
    def test_w06_line_bytes_gate_includes_lf(self):
        # Isolate the writer's byte bound, independently of schema field bounds.
        with mock.patch.object(W,'_encode_checked_record',return_value=({'id':'n.a'},b'x'*65536)):
            with self.assertRaises(Interrupted) as c:self.directory([{}])
        self.assertEqual(c.exception.reason,'record_bytes');self.assertEqual(self.stage.data,{})

    # 取消预算在输出前生效，不能留已写stage假装完整。
    def test_w07_budget_cancel_remains_enforced(self):
        self.writer.budget=Budget(clock=lambda:0,cancelled=lambda:True)
        with self.assertRaises(Interrupted) as c:self.directory(self.nodes)
        self.assertEqual(c.exception.reason,'cancel');self.assertEqual(self.stage.data,{})

    # 合法空目录保留零记录，但未知类型即使为空也不能接受。
    def test_w08_empty_directory_and_unknown_kind(self):
        d=self.directory([]);self.assertEqual(d['record_count'],0);self.assertEqual(d['members'],[])
        with self.assertRaises(ep.ProtocolError):self.directory([],kind='unapproved')


class ReferenceTests(unittest.TestCase):
    # 字段顺序不影响引用键，任一实际字段变化均须改变身份。
    def test_f01_all_fields_and_order_identity(self):
        value=B.case()['analyzer_ref'];key=F._reference_key(value)
        self.assertEqual(key,F._reference_key(dict(reversed(list(value.items())))))
        for field in value:
            changed=dict(value);changed[field]=value[field]+1 if type(value[field]) is int else str(value[field])+'.different'
            with self.subTest(field=field):self.assertNotEqual(key,F._reference_key(changed))

    # 引用键保留bool与int类型，不借Python相等规则合并。
    def test_f02_bool_int_types_distinct(self):
        self.assertNotEqual(F._reference_key({'a':True}),F._reference_key({'a':1}))

    # 只接扁平受限引用，嵌套／浮点／非字符串键不能进快捷键路径。
    def test_f03_nested_or_nonjson_rejected(self):
        for value in ({'a':[]},{'a':{}},{'a':1.0},{1:'a'},[],None):
            with self.subTest(value=value),self.assertRaises(ep.ProtocolError):F._reference_key(value)

    # 当前引用内容变化必须重新取键，不复用对象曾经成功的缓存。
    def test_f04_current_reference_not_success_cache(self):
        value={'a':'original'};old=F._reference_key(value);value['a']='new'
        self.assertNotEqual(old,F._reference_key(value))

    # 用失败替身确认扁平成员比较不误走通用对象摘要路径。
    def test_f05_reference_membership_does_not_hash_objects(self):
        with mock.patch.object(F,'object_digest',side_effect=AssertionError('not used for flat membership')):
            self.assertTrue(F._reference_key(B.case()['analyzer_ref']))

    # 合法完整投影仍由当前读取器核对，不仅测试快捷键单函数。
    def test_f06_original_projection_and_current_bytes(self):
        c,g=B.case(),B.golden();self.assertTrue(B.fact_check(c,g,{}))

    # 派生边的算法SHA不在授权引用内须拒绝，其他字段合法不能补此事实。
    def test_f07_forged_algorithm_not_authorized(self):
        c,g=B.case(),B.golden();rows=copy.deepcopy(g['records']['edge'])
        row=next(x for x in rows if x['origin']['kind']=='derived')
        row['origin']['algorithm_ref']['sha256']='0'*64
        with self.assertRaises(ep.ProtocolError) as caught:B.fact_check(c,g,{'edge':rows})
        self.assertEqual(caught.exception.code,ep.ErrorCode.REFERENCE_UNAUTHORIZED)

    # 索引依赖摘要伪造须返回引用未授权，而非视为无依赖。
    def test_f08_forged_dependency_not_authorized(self):
        c,g=B.case(),B.golden();rows=copy.deepcopy(g['records']['index'])
        row=next(x for x in rows if x['dependency_refs']);row['dependency_refs'][0]['sha256']='0'*64
        with self.assertRaises(ep.ProtocolError) as caught:B.fact_check(c,g,{'index':rows})
        self.assertEqual(caught.exception.code,ep.ErrorCode.REFERENCE_UNAUTHORIZED)


class MaterialTests(unittest.TestCase):
    # 只在测试内独立载入摘要固定的旧工程夹具，不改revision-baselines或生产模块。
    def legacy(self,files):
        path=Path(__file__).resolve().parents[3]/'revision-baselines/verification/security_engine_v2/support.py'
        raw=path.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),'60f70a406e36641f602222e449f4fe51b7a6648dc81bd13b046a9ba1a2196648')
        spec=importlib.util.spec_from_file_location('d88_readonly_legacy_fixture',path)
        module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
        return module.Engineering(files)

    # 空工程输入仍须形成符合schema的能力材料。
    def test_b01_empty_capability_valid(self):
        c=H.Engineering({});self.assertTrue(ep.validate('se.capability_release_view/1',c.values['capability']))

    # 没有源码时，文件／前端／清单保持真空集，不塞占位来源。
    def test_b02_empty_sources_and_frontends_stay_empty(self):
        c=H.Engineering({});self.assertEqual(c.files,{})
        for key in ('files','language_frontends'):self.assertEqual(c.values['manifest'][key],[])
        self.assertEqual(c.values['inventory']['entries'],[])

    # 五类总体摘要仍存在，零源码执行单元确为零，二者分母不混淆。
    def test_b03_five_populations_zero_units(self):
        c=H.Engineering({});v=c.values;p=ep.index_coverage_plan(v['job'],v['manifest'],v['inventory'],v['capability'])
        self.assertEqual(len(p.population_digests),5);self.assertEqual(len(p.units),0)

    # 旧夹具的无cell形状仍不满足当前契约，不能为兼容而放宽schema。
    def test_b04_old_empty_cells_still_rejected(self):
        c=self.legacy({});self.assertEqual(c.values['capability']['cells'],[])
        with self.assertRaises(ep.ProtocolError) as caught:ep.validate('se.capability_release_view/1',c.values['capability'])
        self.assertEqual(caught.exception.code,ep.ErrorCode.SCHEMA_INVALID)

    # 工程材料只能experimental，不能自带正式批准或验收引用。
    def test_b05_no_production_or_acceptance_claim(self):
        c=H.Engineering({});v=c.values['capability']
        self.assertEqual(v['state'],'experimental');self.assertEqual(v['acceptance_refs'],[])
        self.assertIsNone(v['approval_ref']);self.assertTrue(all(not x['acceptance_refs'] for x in v['cells']))

    # 非空Python材料与旧夹具完整相等，不只比较单个计数。
    def test_b06_nonempty_python_exact_original_material(self):
        files={'a.py':b'x = 1\n'};self.assertEqual(H.Engineering(files).values,self.legacy(files).values)

    # 混合语言非空材料也保持原形状和来源。
    def test_b07_nonempty_mixed_exact_original_material(self):
        files={'a.py':b'x=1\n','b.js':b'export const y=1;\n'}
        self.assertEqual(H.Engineering(files).values,self.legacy(files).values)

    # 重新封材料不补虚构source／frontend引用，空源分母不被篡改。
    def test_b08_reseal_preserves_zero_source_denominator(self):
        c=H.Engineering({});before=copy.deepcopy(c.values);c.reseal();self.assertEqual(c.values,before)
        self.assertEqual(c.values['job']['read_grants'][0]['source_refs'],[])
        self.assertEqual(c.values['job']['index_options']['frontend_refs'],[])
