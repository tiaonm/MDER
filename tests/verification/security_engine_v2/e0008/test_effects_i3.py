"""路径抽象载体与证明父边的直接算法检查，不执行文件系统。"""
from dataclasses import replace
import unittest
from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.path_effects import carried_value, effect_indices, divided_path
from security_engine.semantics.domain import Value, State
from security_engine.semantics.calls import CallRequest
from security_engine.semantics.ir import Origin
from security_engine.semantics.limits import Bounds


class PathEffectTests(unittest.TestCase):
    def request(self, values, labels=()):
        return CallRequest('f', (), 'call', Origin('file','files.py','a'*64), Value(), tuple(values), tuple(labels), State(),
                           tuple('proof'+str(i) for i in range(len(values))))

    def effect(self, target, values, labels=()):
        language = 'javascript' if target.startswith('path.') else 'python'
        model = catalogue().resolve(language, target)
        return carried_value(self.request(values,labels), model, target, Bounds())

    def test_constructor_retains_source_and_actual_proof(self):
        value, proof = self.effect('pathlib.Path', (Value.parameter('input'),))
        self.assertEqual(value.sources, {'input'}); self.assertEqual(proof, ('proof0',))
        self.assertIn('pathlib.Path', value.types)

    def test_constructor_all_explicit_segments_carry_source(self):
        value, proof = self.effect('pathlib.Path', (Value.literal('str','/srv/files'), Value.parameter('name')))
        self.assertEqual(value.sources, {'name'}); self.assertEqual(proof, ('proof0','proof1'))

    def test_python_join_not_just_first_segment(self):
        value, _ = self.effect('os.path.join', (Value.literal('str','/srv/files'), Value.parameter('name')))
        self.assertEqual(value.sources, {'name'}); self.assertFalse(value.guarantees)

    def test_javascript_resolve_is_flow_not_safety_proof(self):
        value, _ = self.effect('path.resolve', (Value.literal('str','/srv/files'), Value.parameter('name')))
        self.assertEqual(value.sources, {'name'}); self.assertFalse(value.guarantees)

    def test_bound_joinpath_carries_receiver_and_child(self):
        value, proof = self.effect('pathlib.Path.joinpath', (Value.parameter('root'),Value.parameter('name')))
        self.assertEqual(value.sources, {'root','name'}); self.assertEqual(proof, ('proof0','proof1'))

    def test_bound_resolve_does_not_flow_strict_flag(self):
        value, proof = self.effect('pathlib.Path.resolve', (Value.parameter('name'), Value.parameter('strict-flag')), ('','strict'))
        self.assertEqual(value.sources, {'name'}); self.assertEqual(proof, ('proof0',))

    def test_unsupported_expansion_retains_source_and_unknown(self):
        value, proof = self.effect('os.path.join', (Value.parameter('segments'),), ('*',))
        self.assertEqual(value.sources, {'segments'}); self.assertIn('model_argument_shape_unknown',value.unknowns)
        self.assertEqual(proof, ('proof0',))

    def test_arbitrary_empty_returns_from_not_variadic(self):
        req=self.request((Value.parameter('ignored'),)); model={'argument':0,'keywords':[],'returns_from':[]}
        self.assertEqual(effect_indices(req,model,'ordinary.join'), ())

    def test_literal_path_is_not_invented_external_source(self):
        value, _ = self.effect('pathlib.Path', (Value.literal('str','/srv/files/readme.txt'),))
        self.assertFalse(value.sources); self.assertEqual({x.value for x in value.constants},{'/srv/files/readme.txt'})

    def test_path_operator_keeps_segment_source_without_safety_guarantee(self):
        path,_=self.effect('pathlib.Path',(Value.literal('str','/srv/files'),))
        value=divided_path(path,Value.parameter('name'),Bounds())
        self.assertEqual(value.sources,{'name'});self.assertIn('pathlib.Path',value.types);self.assertFalse(value.guarantees)

    def test_non_path_operator_not_assumed_overload(self):
        self.assertIsNone(divided_path(Value.parameter('ordinary'),Value.parameter('value'),Bounds()))

    def test_default_path_is_explicit_unknown_current_directory_not_invalid_shape(self):
        value,proof=self.effect('pathlib.Path',())
        self.assertEqual(value.unknowns,{'path_current_directory_unresolved'});self.assertEqual(proof,())

    def test_single_component_mutations_are_not_general_path_join_models(self):
        self.assertIsNone(catalogue().resolve('python','pathlib.Path.with_suffix'))
        self.assertIsNone(catalogue().resolve('python','pathlib.Path.with_name'))
