"""format实际字段与SQL槽负例；不调用项目format/驱动/对象协议。"""
from dataclasses import replace
from types import SimpleNamespace
import unittest
from security_engine.development.catalogue_i3 import catalogue, documents, VERSION
from security_engine.rules.string_effects import format_value
from security_engine.rules.usage_arguments import select_usage
from security_engine.semantics.calls import CallRequest
from security_engine.semantics.domain import Value, State, HeapObject
from security_engine.semantics.ir import Origin
from security_engine.semantics.limits import Bounds


class StringEffectTests(unittest.TestCase):
    def source(self): return replace(Value.parameter('input'), types=frozenset(('str',)))
    def request(self, values, labels=(), state=None):
        return CallRequest('f', (), 'site', Origin('file', 'authored.py', 'a'*64), Value(), tuple(values), tuple(labels),
                           state or State(reachable=True), tuple('arg'+str(i) for i in range(len(values))))
    def effect(self, template, *actual, labels=()):
        return format_value(self.request((Value.literal('str', template), *actual), labels), Bounds())

    def test_actual_positional_field_carries_its_source(self):
        value, parents = self.effect('SELECT {}', self.source())
        self.assertEqual(value.sources, frozenset(('input',))); self.assertEqual(parents, ('arg0', 'arg1'))

    def test_unused_extra_argument_does_not_affect_constant_query_text(self):
        value, parents = self.effect('SELECT 1', self.source())
        self.assertFalse(value.sources); self.assertEqual(parents, ('arg0',))

    def test_numbered_field_uses_actual_slot_not_first_argument(self):
        value, parents = self.effect('SELECT {1}', Value.literal('str', 'fixed'), self.source())
        self.assertEqual(value.sources, frozenset(('input',))); self.assertEqual(parents, ('arg0', 'arg2'))

    def test_named_field_uses_only_matching_keyword(self):
        value, parents = self.effect('SELECT {term}', self.source(), Value.literal('str', 'other'), labels=('', 'term', 'ignored'))
        self.assertEqual(value.sources, frozenset(('input',))); self.assertEqual(parents, ('arg0', 'arg1'))

    def test_attribute_nested_spec_conversion_and_missing_fields_remain_unknown(self):
        for text in ('{item.name}', '{0[0]}', '{0!r}', '{0:10}', '{missing}', '{0} {}', '{'):
            with self.subTest(text=text):
                self.assertTrue(self.effect(text, self.source())[0].unknowns)

    def test_structured_object_conversion_is_not_declared_string_flow(self):
        value, parents = self.effect('{}', Value(points=frozenset(('x',)), types=frozenset(('object',))))
        self.assertIn('string_format_object_conversion_unknown', value.unknowns); self.assertEqual(parents, ())

    def test_spread_argument_shape_cannot_get_precise_field_support(self):
        value, parents = self.effect('{}', self.source(), labels=('', '*'))
        self.assertIn('string_format_argument_shape_unknown', value.unknowns); self.assertEqual(parents, ())

    def test_dbapi_and_sequelize_objects_do_not_inherit_pg_text_config(self):
        c = catalogue(); source = self.source(); v = Value(points=frozenset(('config',)))
        state = State(reachable=True).object('config', HeapObject(fields=(('text', source),)))
        for language, target in [('python', 'dbapi.cursor.execute'), ('python', 'sqlite3.cursor.execute'),
                                 ('javascript', 'sequelize.instance.query')]:
            with self.subTest(target=target):
                selection = select_usage(self.request((v,), state=state), c.resolve(language, target), target, Bounds())
                self.assertIsNone(selection.value)
                self.assertIn('query_object_not_supported_sql_text', selection.gaps)
        pg = select_usage(self.request((v,), state=state), c.resolve('javascript', 'pg.Pool.query'), 'pg.Pool.query', Bounds())
        self.assertEqual(pg.value.sources, frozenset(('input',)))

    def test_new_pack_identity_and_same_four_rule_ids_are_explicit(self):
        rules, models = documents()
        self.assertEqual(VERSION, 'e-development-mechanisms/0.2.1-rc1')
        self.assertEqual((rules['version'], models['version']), ('0.2.1-rc1', '0.2.1-rc1'))
        self.assertEqual({r['id'] for r in rules['rules']}, {'native.sql', 'native.command', 'native.ssrf', 'native.path'})
