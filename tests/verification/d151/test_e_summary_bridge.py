"""D151 E函数边界复用契约；只用良性抽象值，不执行输入源码或native。"""
from dataclasses import dataclass, replace
import ast
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[3]
sys.path.insert(0,str(ROOT/'src'))
from product_console.security.ai import e_summary_bridge as b
from security_engine.semantics.domain import Value as EV, State
from security_engine.semantics.calls import CallOutcome
from security_engine.semantics.summaries import Summary, ContextInput
from security_engine.semantics.limits import BudgetStop


@dataclass(frozen=True)
class MValue:
    """中性测试域，不借项目检测器的实现当本组判据。"""
    kind:str='unknown'
    data:object=None
    sources:tuple=()
    value_type:str='unknown'


def literal(value):
    return MValue('constant',value,value_type='none'if value is None else type(value).__name__)


def setup(text='def helper(x):\n    return x\ndef caller():\n    return helper("left")\n'):
    raw=text.encode('utf8')if isinstance(text,str)else text
    tree=ast.parse(raw.decode('utf-8-sig'))
    nodes=[n for n in tree.body if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef))]
    bridge=b.SummaryBridge(raw,'control.py',nodes,constant_factory=literal,
        unknown_factory=lambda reason:MValue('unknown',reason))
    fn=nodes[0]; call=next(n for n in ast.walk(nodes[-1])if isinstance(n,ast.Call))
    return bridge,fn,call


def invoke(bridge,fn,call,args=None,labels=None,callback=None,points=None):
    """模拟管理侧提供原位和抽象值，不导入/调用其中helper或caller。"""
    nodes=[*call.args,*[k.value for k in call.keywords]]
    if args is None:args=[literal(n.value)for n in nodes]
    if labels is None:labels=['']*len(call.args)+[k.arg or '**'for k in call.keywords]
    if points is None:points=[bridge._point(n,'call_argument')for n in nodes]
    callback=callback or (lambda bound:b.BodyResult(bound.get('x',literal(None)),return_points=(bridge._point(fn.body[0],'return'),)))
    return bridge.call(fn,args,labels,points,bridge._point(call,'local_function_call'),callback)


class EBoundary(unittest.TestCase):
    def test_01_actual_E_summary_is_returned(self):
        bridge,fn,call=setup();out=invoke(bridge,fn,call)
        self.assertIsInstance(out.summary,Summary)
        self.assertTrue(out.binding_valid);self.assertTrue(out.callback_ran)
        self.assertEqual(out.value,literal('left'))

    def test_02_actual_context_population_created(self):
        bridge,fn,call=setup();invoke(bridge,fn,call)
        self.assertTrue(bridge.engine.contexts)
        self.assertTrue(all(isinstance(v,ContextInput)for v in bridge.engine.contexts.values()))

    def test_03_keyword_order_does_not_bind_all_to_all(self):
        bridge,fn,call=setup('def helper(x,y):\n    return x\ndef caller():\n    return helper(y="right",x="left")\n')
        captured={}
        out=invoke(bridge,fn,call,callback=lambda bound:(captured.update(bound)or b.BodyResult(bound['x'])))
        self.assertEqual(out.value.data,'left');self.assertEqual(captured['y'].data,'right')
        slots=bridge.receipts[0]['parameter_slots'];self.assertNotEqual(slots[0]['argument_steps'],slots[1]['argument_steps'])

    def test_04_positional_only_keyword_is_unknown_not_body_call(self):
        bridge,fn,call=setup('def helper(x,/):\n    return x\ndef caller():\n    return helper(x="left")\n')
        out=invoke(bridge,fn,call,callback=lambda _:self.fail('must not run callback'))
        self.assertFalse(out.callback_ran);self.assertIn('e_argument_binding_partial',out.gaps)

    def test_05_keyword_only_not_filled_from_position(self):
        bridge,fn,call=setup('def helper(*,x):\n    return x\ndef caller():\n    return helper("left")\n')
        self.assertFalse(invoke(bridge,fn,call).callback_ran)

    def test_06_literal_default_comes_from_E_binding(self):
        bridge,fn,call=setup('def helper(x="default"):\n    return x\ndef caller():\n    return helper()\n')
        self.assertEqual(invoke(bridge,fn,call).value,literal('default'))

    def test_07_missing_required_argument_is_not_default_none(self):
        bridge,fn,call=setup('def helper(x):\n    return x\ndef caller():\n    return helper()\n')
        out=invoke(bridge,fn,call);self.assertFalse(out.binding_valid);self.assertIsNone(out.summary)

    def test_08_duplicate_positional_and_keyword_rejected(self):
        bridge,fn,call=setup('def helper(x):\n    return x\ndef caller():\n    return helper("left",x="right")\n')
        self.assertFalse(invoke(bridge,fn,call).callback_ran)

    def test_09_star_expansion_unknown_no_callback(self):
        bridge,fn,call=setup('def helper(x):\n    return x\ndef caller():\n    return helper(*data)\n')
        out=invoke(bridge,fn,call,[MValue('sequence')],['*'])
        self.assertFalse(out.callback_ran)

    def test_10_extra_positional_unknown(self):
        bridge,fn,call=setup('def helper(x):\n    return x\ndef caller():\n    return helper("left","right")\n')
        self.assertFalse(invoke(bridge,fn,call).binding_valid)

    def test_11_extra_keyword_unknown(self):
        bridge,fn,call=setup('def helper(x):\n    return x\ndef caller():\n    return helper("left",unknown="right")\n')
        self.assertFalse(invoke(bridge,fn,call).binding_valid)

    def test_12_opaque_default_does_not_become_literal(self):
        bridge,fn,call=setup('def helper(x=factory()):\n    return x\ndef caller():\n    return helper()\n')
        self.assertFalse(invoke(bridge,fn,call).binding_valid)

    def test_13_E_apply_result_is_actually_consumed(self):
        bridge,fn,call=setup()
        original=bridge.engine.apply
        def replacement(request,summary):
            applied=original(request,summary)
            return replace(applied,value=EV.literal('str','after-E-apply'))
        with patch.object(bridge.engine,'apply',side_effect=replacement):out=invoke(bridge,fn,call)
        self.assertEqual(out.value.data,'after-E-apply')

    def test_14_constant_return_does_not_borrow_argument_source(self):
        bridge,fn,call=setup()
        source=MValue('input',sources=(bridge._point(call.args[0],'request_input'),),value_type='str')
        out=invoke(bridge,fn,call,[source],callback=lambda bound:b.BodyResult(literal('fixed'),return_points=(bridge._point(fn.body[0],'return'),)))
        self.assertEqual(out.value,literal('fixed'));self.assertEqual(out.value.sources,())
        proof=bridge.engine.evidence[out.summary.proof_roots[0]]
        self.assertFalse(proof.parents)

    def test_15_request_parameter_preserves_argument_and_parameter_points(self):
        bridge,fn,call=setup();source=MValue('request','flask.import_bound_request')
        out=invoke(bridge,fn,call,[source])
        self.assertEqual(out.value.kind,'request')
        self.assertEqual({p['role']for p in out.value.sources},{'local_function_argument','local_function_parameter'})

    def test_16_constant_argument_never_decorated_as_input(self):
        bridge,fn,call=setup();out=invoke(bridge,fn,call)
        self.assertEqual(out.value.sources,());self.assertEqual(out.value.kind,'constant')

    def test_17_return_edge_only_references_matching_parameter(self):
        bridge,fn,call=setup('def helper(x,y):\n    return x\ndef caller():\n    return helper("left","right")\n')
        args=[MValue('input',sources=(bridge._point(n,'request_input'),))for n in call.args]
        out=invoke(bridge,fn,call,args)
        proof=bridge.engine.evidence[out.summary.proof_roots[0]]
        parameters={p.operation+':'+str(p.origin.point('start_column_byte')):p.id for p in bridge.engine.evidence.values()if p.operation=='parameter'}
        self.assertEqual(len(proof.parents),1);self.assertEqual(len(parameters),2)

    def test_18_partial_body_does_not_return_known_clean(self):
        bridge,fn,call=setup();out=invoke(bridge,fn,call,callback=lambda _:b.BodyResult(literal('fixed'),processing_state='partial',reasons=('global_effect_unknown',)))
        self.assertEqual(out.value.kind,'unknown');self.assertEqual(out.processing_state,'partial')

    def test_19_explicit_throw_not_changed_to_normal_return(self):
        bridge,fn,call=setup();out=invoke(bridge,fn,call,callback=lambda _:b.BodyResult(MValue(),returns_normally=False,may_throw=True))
        self.assertFalse(out.returns_normally);self.assertTrue(out.may_throw)

    def test_20_callback_exception_not_swallowed_as_success(self):
        bridge,fn,call=setup()
        def broken(_):raise RuntimeError('author defect')
        with self.assertRaisesRegex(RuntimeError,'author defect'):invoke(bridge,fn,call,callback=broken)
        self.assertEqual(bridge.frames,[])

    def test_21_recursive_call_stays_unknown_without_second_body(self):
        bridge,fn,call=setup();captured=[]
        def callback(bound):
            nested=invoke(bridge,fn,call,callback=lambda _:self.fail('recursive callback'))
            captured.append(nested)
            return b.BodyResult(nested.value,processing_state='partial')
        invoke(bridge,fn,call,callback=callback)
        self.assertIn('e_recursive_function_boundary_unknown',captured[0].gaps)

    def test_22_async_body_is_not_executed(self):
        bridge,fn,call=setup('async def helper(x):\n    return x\ndef caller():\n    return helper("left")\n')
        self.assertFalse(invoke(bridge,fn,call).callback_ran)

    def test_23_generator_body_is_not_executed(self):
        bridge,fn,call=setup('def helper(x):\n    yield x\ndef caller():\n    return helper("left")\n')
        self.assertFalse(invoke(bridge,fn,call).callback_ran)

    def test_24_decorated_helper_not_assumed_same_callable(self):
        bridge,fn,call=setup('@wrapper\ndef helper(x):\n    return x\ndef caller():\n    return helper("left")\n')
        self.assertFalse(invoke(bridge,fn,call).callback_ran)

    def test_25_same_coordinates_different_function_AST_rejected(self):
        raw=b'def helper(x):\n    return x\n'
        fake=ast.parse(raw.decode()).body[0];fake.name='different'
        with self.assertRaisesRegex(ValueError,'source_mismatch'):
            b.SummaryBridge(raw,'control.py',[fake],constant_factory=literal,unknown_factory=lambda _:MValue())

    def test_26_point_other_file_identity_rejected(self):
        bridge,fn,call=setup();points=[{**bridge._point(call.args[0],'arg'),'path':'other.py'}]
        with self.assertRaisesRegex(ValueError,'point_identity'):invoke(bridge,fn,call,points=points)

    def test_27_point_wrong_line_rejected(self):
        bridge,fn,call=setup();points=[{**bridge._point(call.args[0],'arg'),'start_line':1}]
        with self.assertRaisesRegex(ValueError,'point_line'):invoke(bridge,fn,call,points=points)

    def test_28_return_point_cannot_be_arbitrary_source_text(self):
        bridge,fn,call=setup()
        with self.assertRaisesRegex(ValueError,'not_return'):
            invoke(bridge,fn,call,callback=lambda _:b.BodyResult(literal('fixed'),return_points=(bridge._point(call,'return'),)))

    def test_29_raw_source_BOM_CRLF_point_is_preserved(self):
        bridge,fn,call=setup(b'\xef\xbb\xbfdef helper(x):\r\n    return x\r\ndef caller():\r\n    return helper("left")\r\n')
        out=invoke(bridge,fn,call);self.assertEqual(out.value.data,'left')
        for point in out.evidence:self.assertTrue(bridge.raw[point['start_byte']:point['end_byte']])
        self.assertEqual(bridge.raw[:3],b'\xef\xbb\xbf')

    def test_30_post_callback_deadline_not_accepted_as_late_success(self):
        bridge,fn,call=setup()
        def slow(_):
            bridge.budget.started-=6
            return b.BodyResult(literal('late'))
        out=invoke(bridge,fn,call,callback=slow)
        self.assertTrue(out.callback_ran);self.assertTrue(out.binding_valid);self.assertIsNone(out.summary)
        self.assertIn('e_budget_job_deadline',out.gaps)

    def test_31_original_E_bounds_remain_64_8_5(self):
        bridge,_,_=setup()
        self.assertEqual((bridge.budget.bounds.state_publications,bridge.budget.bounds.recursive_started_rounds,bridge.budget.bounds.explanation_depth),(64,8,5))

    def test_32_source_byte_limit_enforced(self):
        with self.assertRaisesRegex(ValueError,'source_limit'):
            b.SummaryBridge(b'#'*(256*1024+1),'control.py',[],constant_factory=literal,unknown_factory=lambda _:MValue())

    def test_33_dependency_paths_fixed_roots_and_actual_hashes(self):
        value=b.dependency_manifest();self.assertFalse(value['native_acceptance']);self.assertFalse(value['formal_frontend_called'])
        self.assertEqual(len({r['path']for r in value['members']}),len(b.dependency_paths()))
        for row in value['members']:
            self.assertTrue(row['path'].startswith(('src/security_engine/','src/engine_protocol/')))
            self.assertEqual(b.sha256((ROOT/row['path']).read_bytes()).hexdigest(),row['sha256'])

    def test_34_no_native_parser_imported_by_boundary(self):
        self.assertNotIn('tree_sitter',sys.modules)
        self.assertNotIn('security_engine.frontends.javascript',sys.modules)

    def test_35_unexpected_body_shape_raises_not_false_clean(self):
        bridge,fn,call=setup()
        with self.assertRaisesRegex(ValueError,'body_result'):invoke(bridge,fn,call,callback=lambda _:literal('wrong carrier'))

    def test_36_unsupported_opaque_value_rejected_not_repr_hashed(self):
        bridge,fn,call=setup()
        with self.assertRaisesRegex(ValueError,'value_shape'):invoke(bridge,fn,call,[MValue('opaque',object())])

    def test_37_same_origin_two_parameters_not_both_return_parents(self):
        bridge,fn,call=setup('def helper(x,y):\n    return x\ndef caller():\n    return helper("left","right")\n')
        value=MValue('input',sources=(bridge._point(call,'request_input'),))
        out=invoke(bridge,fn,call,[value,value])
        proof=bridge.engine.evidence[out.summary.proof_roots[0]]
        self.assertEqual(len(proof.parents),1,'共享来源不是使用了两个参数的证明')

    def test_38_equal_literal_value_not_argument_use_proof(self):
        bridge,fn,call=setup()
        out=invoke(bridge,fn,call,callback=lambda _:b.BodyResult(literal('left'),return_points=(bridge._point(fn.body[0],'return'),)))
        proof=bridge.engine.evidence[out.summary.proof_roots[0]]
        self.assertFalse(proof.parents,'数值相等不能证明参数被读取')

    def test_39_sealed_function_does_not_run_callback_again(self):
        bridge,fn,call=setup();fid=bridge.functions[id(fn)].id
        bridge.budget.seal(fid,'state_publication_limit')
        out=invoke(bridge,fn,call,callback=lambda _:self.fail('封存函数不得再次运行回调'))
        self.assertFalse(out.callback_ran);self.assertIsNone(out.summary)
        self.assertIn('e_budget_state_publication_limit',out.gaps)

    def test_40_publication_64_accepts_but_65_seals_without_success(self):
        bridge,fn,call=setup();fid=bridge.functions[id(fn)].id
        bridge.budget.publications[fid]=63
        accepted=invoke(bridge,fn,call,callback=lambda _:b.BodyResult(literal('publication64')))
        self.assertIsNotNone(accepted.summary);self.assertEqual(bridge.budget.publications[fid],64)
        rejected=invoke(bridge,fn,call,callback=lambda _:b.BodyResult(literal('publication65')))
        self.assertIsNone(rejected.summary);self.assertTrue(rejected.callback_ran)
        self.assertIn('e_budget_state_publication_limit',rejected.gaps)
        self.assertEqual(bridge.budget.publications[fid],64)
        final=invoke(bridge,fn,call,callback=lambda _:self.fail('封存后不重跑'))
        self.assertFalse(final.callback_ran)

    def test_41_partial_source_return_is_unknown_but_preserves_source_evidence(self):
        bridge,fn,call=setup();point=bridge._point(call.args[0],'request_input')
        source=MValue('input',sources=(point,),value_type='bytes')
        out=invoke(bridge,fn,call,[source],callback=lambda bound:b.BodyResult(bound['x'],
            processing_state='partial',reasons=('method_gap',),
            return_points=(bridge._point(fn.body[0],'return'),)))
        self.assertEqual(out.value.kind,'unknown');self.assertEqual(out.value.value_type,'unknown')
        self.assertIn(point,out.value.sources,'丢精度不能把原来源安全清空')
        self.assertTrue(out.summary.proof_roots);self.assertTrue(out.evidence)

    def test_42_actual_applied_state_unknown_prevents_precise_token_decode(self):
        bridge,fn,call=setup();point=bridge._point(call.args[0],'request_input')
        original=bridge.engine.apply
        def state_lost(request,summary):
            applied=original(request,summary)
            return replace(applied,state=replace(applied.state,unknowns=frozenset(('callee_state_unknown',))))
        with patch.object(bridge.engine,'apply',side_effect=state_lost):
            out=invoke(bridge,fn,call,[MValue('input',sources=(point,),value_type='bytes')])
        self.assertEqual(out.value.kind,'unknown');self.assertIn(point,out.value.sources)
        self.assertEqual(out.processing_state,'partial');self.assertIn('e_summary_partial',out.gaps)

    def test_43_actual_downstream_sink_keeps_applied_state_gap_not_precise_candidate(self):
        # 只解析良性材料，不运行其中helper、request或反序列化调用；使用真正M sink判定。
        from product_console.security.ai import deserialization_engine_v3 as analyzer
        source=(b'from flask import Flask,request\nimport pickle\napp=Flask(__name__)\n'
            b'def helper(req):\n return req.data\ndef view():\n return pickle.loads(helper(request))\n')
        original=b.Engine.apply
        def state_lost(engine,request,summary):
            applied=original(engine,request,summary)
            return replace(applied,state=replace(applied.state,unknowns=frozenset(('callee_state_unknown',))))
        with patch.object(b.Engine,'apply',new=state_lost):
            result=analyzer.analyze(source,'app/views.py',analyzer.recipe())
        self.assertFalse(result['candidates'],result)
        self.assertTrue(any(row['reason']=='deserialization_input_origin_unknown'for row in result['gaps']),result)


if __name__=='__main__':unittest.main(verbosity=2)
