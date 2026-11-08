# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""32 disjoint-schema compiler guards; no original methods or oracles changed."""
import ast
import copy
import hashlib
from pathlib import Path
import re
import unittest
from unittest import mock

import engine_protocol as ep
from engine_protocol import schema_registry as S
from verification.engine_protocol_v2 import support as B
from verification.security_engine_v2 import support as H


def arm(tag, *, schema=None, kind_type=None, payload=None):
    fields = {'kind': {'const': tag}}
    if kind_type is not None: fields['kind']['type'] = kind_type
    required = ['kind']
    if schema is not None:
        fields['schema'] = {'const': schema}; required.append('schema')
    if payload is not None:
        fields['payload'] = payload; required.append('payload')
    return {'type': 'object', 'required': required, 'properties': fields, 'additionalProperties': False}


class CompiledDispatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        root = Path(__file__).resolve().parents[3]
        p = root / 'engine_revisions/e1_runtimeperf_0_1_0_rc9/schema_registry.py'
        raw = p.read_bytes()
        pin = root / '规划/冻结计划/D88_E1_runtimeperf_ENV_binding_v5.json'
        import json
        expected = next(x for x in json.loads(pin.read_bytes())['members'] if x['path'] == p.relative_to(root).as_posix())
        if len(raw) != expected['bytes'] or hashlib.sha256(raw).hexdigest() != expected['sha256']:
            raise RuntimeError('accurate rc9 compiler oracle required')
        tree = ast.parse(raw)
        nodes = [x for x in tree.body if (isinstance(x, ast.FunctionDef) and x.name == '_eq')
                 or (isinstance(x, ast.ClassDef) and x.name == '_Compiler')]
        if len(nodes) != 2: raise RuntimeError('complete independent compiler required')
        ns = {'re': re, '_KEYWORDS': S._KEYWORDS, '_TYPES': S._TYPES, 'E': ep.ErrorCode,
              'ProtocolError': ep.ProtocolError, 'fail': S.fail, 'canonical_bytes': ep.canonical_bytes}
        exec(compile(ast.Module(body=nodes, type_ignores=[]), 'pinned-rc9-compiler', 'exec'), ns)
        cls.previous = ns['_Compiler']

    def fn(self, node, defs=None): return S._Compiler(defs or {}).node(node)
    def reject(self, fn, value, code='SCHEMA_INVALID'):
        with self.assertRaises(ep.ProtocolError) as error: fn(value, '$')
        self.assertEqual(error.exception.code.value, code)
    def basic(self, kind='oneOf'): return {kind: [arm('a', kind_type='string'), arm('b', kind_type='string')]}

    def test_t01_oneof_selected_full_positive(self): self.fn(self.basic())({'kind': 'a'}, '$')
    def test_t02_anyof_selected_full_positive(self): self.fn(self.basic('anyOf'))({'kind': 'b'}, '$')
    def test_t03_required_discriminator_missing(self): self.reject(self.fn(self.basic()), {})
    def test_t04_unknown_discriminator(self): self.reject(self.fn(self.basic()), {'kind': 'not-a-branch'})
    def test_t05_unhashable_discriminator_rejected_not_typeerror(self):
        for v in ([], {}, ['a']):
            with self.subTest(v=v): self.reject(self.fn(self.basic()), {'kind': v})
    def test_t06_bool_integer_dispatch_keys_distinct(self):
        fn = self.fn({'oneOf': [arm(True), arm(1)]})
        fn({'kind': True}, '$'); fn({'kind': 1}, '$'); self.reject(fn, {'kind': '1'})
    def test_t07_null_required_constant(self): self.fn({'oneOf': [arm(None), arm('b')]})({'kind': None}, '$')
    def test_t08_selected_branch_still_requires_payload(self):
        self.reject(self.fn({'oneOf': [arm('a', payload={'type': 'string'}), arm('b')]}), {'kind': 'a'})
    def test_t09_selected_branch_rejects_extra_field(self): self.reject(self.fn(self.basic()), {'kind': 'a', 'skip': True})
    def test_t10_selected_branch_checks_pattern(self):
        self.reject(self.fn({'oneOf': [arm('a', payload={'type': 'string', 'pattern': '^[a-z]+$'}), arm('b')]}), {'kind': 'a', 'payload': 'NO'})
    def test_t11_selected_branch_checks_numeric_bounds(self):
        self.reject(self.fn({'oneOf': [arm('a', payload={'type': 'integer', 'minimum': 2}), arm('b')]}), {'kind': 'a', 'payload': 1})
    def test_t12_secondary_necessary_tag_is_required(self):
        self.reject(self.fn({'oneOf': [arm('a', schema='v1'), arm('b', schema='v2')]}), {'kind': 'a'})
    def test_t13_secondary_mismatch_preserves_pruning_error_order(self):
        node = {'oneOf': [arm('a', schema='v1', payload={'uniqueItems': True}), arm('b', schema='v2')]}
        self.reject(self.fn(node), {'kind': 'a', 'payload': ['x'*16385], 'schema': 'wrong'})
    def test_t14_matching_branch_budget_error_propagates(self):
        node = {'oneOf': [arm('a', schema='v1', payload={'uniqueItems': True}), arm('b', schema='v2')]}
        self.reject(self.fn(node), {'kind': 'a', 'schema': 'v1', 'payload': ['x'*16385]}, 'BUDGET_LIMIT')
    def test_t15_overlapping_oneof_falls_back_and_rejects(self): self.reject(self.fn({'oneOf': [arm('a'), arm('a')]}), {'kind': 'a'})
    def test_t16_overlapping_anyof_falls_back_and_accepts(self): self.fn({'anyOf': [arm('a'), arm('a')]})({'kind': 'a'}, '$')
    def test_t17_optional_tag_cannot_select_exclusively(self):
        optional = arm('a'); optional['required'] = []
        self.fn({'oneOf': [optional, arm('b')]})({}, '$')
    def test_t18_nullable_object_cannot_prune_null(self):
        nullable = arm('a'); nullable['type'] = ['object', 'null']
        self.fn({'oneOf': [nullable, arm('b')]})(None, '$')
    def test_t19_bare_refs_have_complete_branch_checks(self):
        fn = self.fn({'oneOf': [{'$ref': '#/$defs/a'}, {'$ref': '#/$defs/b'}]}, {'a': arm('a'), 'b': arm('b')})
        fn({'kind': 'a'}, '$'); self.reject(fn, {'kind': 'a', 'extra': 1})
    def test_t20_ref_wrapper_allof_not_lost(self):
        n = {'oneOf': [{'$ref': '#/$defs/a', 'allOf': [{'properties': {'kind': {'maxLength': 0}}}]}, arm('b')]}
        self.reject(self.fn(n, {'a': arm('a')}), {'kind': 'a'})
    def test_t21_no_success_result_or_input_alias_cache(self):
        fn = self.fn(self.basic()); v = {'kind': 'a'}; fn(v, '$'); v['extra'] = 1; self.reject(fn, v)
    def test_t22_public_node_bytes_and_digest_unchanged(self):
        for row in B.golden()['records']['node']:
            with self.subTest(id=row['id']):
                actual = ep.validate('se.node_record/1', row)
                self.assertEqual(actual.as_dict(), row)
                self.assertEqual(actual.sha256, hashlib.sha256(H.literal(row)).hexdigest())
    def test_t23_public_unknown_origin_tag_rejected(self):
        row = copy.deepcopy(B.golden()['records']['node'][0]); row['origin']['kind'] = 'unknown'
        with self.assertRaises(ep.ProtocolError) as error: ep.validate('se.node_record/1', row)
        self.assertEqual(error.exception.code, ep.ErrorCode.SCHEMA_INVALID)
    def test_t24_rc9_differential_matrix(self):
        nodes = [self.basic(), self.basic('anyOf'), {'oneOf': [arm('a'), arm('a')]},
                 {'oneOf': [arm(True), arm(1)]}, {'oneOf': [arm('a', schema='v1'), arm('b', schema='v2')]}]
        values = [None, [], 1, True, {}, {'kind': []}, {'kind': {}}, {'kind': 'unknown'}]
        for tag in ('a', 'b', True, 1, None):
            values.extend([{'kind': tag}, {'kind': tag, 'schema': 'v1'}, {'kind': tag, 'extra': 1}])
        def verdict(fn, value):
            try: fn(copy.deepcopy(value), '$'); return ('pass',)
            except ep.ProtocolError as e: return ('error', e.code.value, str(e))
        for i, node in enumerate(nodes):
            new, old = self.fn(node), self.previous({}).node(node)
            for j, value in enumerate(values):
                with self.subTest(schema=i, input=j): self.assertEqual(verdict(new, value), verdict(old, value))
    def test_t25_integer_strict_type_not_bool(self):
        fn = self.fn({'type': 'integer'}); fn(0, '$')
        for value in (True, False, '1', 1.0, None):
            with self.subTest(value=value): self.reject(fn, value)
    def test_t26_integer_range_and_safe_default(self):
        fn = self.fn({'type': 'integer', 'minimum': -1, 'maximum': 2}); fn(-1, '$'); fn(2, '$')
        self.reject(fn, -2); self.reject(fn, 3); self.reject(self.fn({'type': 'integer'}), 9007199254740992)
    def test_t27_integer_const_and_enum_type_equality(self):
        self.reject(self.fn({'type': 'integer', 'const': True}), 1)
        self.reject(self.fn({'type': 'integer', 'enum': [True, '1', 1.0]}), 1)
        self.fn({'type': 'integer', 'const': 1, 'enum': [1]})(1, '$')
    def test_t28_object_type_required_unknown_checks(self):
        fn = self.fn(arm('a'))
        for value in (None, [], {}, {'kind': 'a', 'extra': 1}):
            with self.subTest(value=value): self.reject(fn, value)
    def test_t29_open_object_validates_known_properties(self):
        fn = self.fn({'type': 'object', 'properties': {'n': {'type': 'integer'}}})
        fn({'n': 1, 'other': 'yes'}, '$'); self.reject(fn, {'n': True})
    def test_t30_union_does_not_erase_enclosing_allof(self):
        n = {'allOf': [self.basic(), {'properties': {'kind': {'maxLength': 0}}}]}
        self.reject(self.fn(n), {'kind': 'a'})
    def test_t31_all_branches_compiled_unknown_vocabulary_rejected(self):
        with self.assertRaises(ep.ProtocolError) as e: self.fn({'oneOf': [arm('a'), {'unevaluatedProperties': False}]})
        self.assertEqual(e.exception.code, ep.ErrorCode.VERSION_UNSUPPORTED)
    def test_t32_disjoint_string_tag_does_not_scan_branch_equalities(self):
        fn = self.fn({'oneOf': [arm('a', kind_type='string'), arm('b', kind_type='string'), arm('c', kind_type='string')]})
        with mock.patch.object(S, '_eq', side_effect=AssertionError('linear branch tag scan')):
            fn({'kind': 'c'}, '$')
