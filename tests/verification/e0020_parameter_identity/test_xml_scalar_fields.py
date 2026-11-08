"""原创获准XML构造参数→普通字段形状；安全AST/手工IR，不执行XML库或项目。"""
from hashlib import sha256
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.config_inputs import AuxiliaryConfig
from security_engine.rules.python_slots import SlotBindings
from security_engine.rules.xml_scalar_fields import XmlScalarFields
from security_engine.semantics.ir import Program
from security_engine.semantics.limits import Budget
from verification.e0017_python_flow.test_real_shapes import ComplexOriginalFixture
from verification.e0020_parameter_identity.test_plain_slots import slot, value_fixture


OPERATIONS = '''class EntryBase:
    def __init__(current, note, caption=None):
        current.note = note
        current.caption = caption
    def execute(current, envelope):
        return current.preview(envelope)
    def preview(current, envelope):
        return None
class SelectedEntry(EntryBase):
    def preview(current, envelope):
        return current.note
class PrintedEntry(EntryBase):
    def preview(current, envelope):
        return current.note
'''
DRIVER = '''import journal
import journal.entries
import xml.etree.ElementTree as readingXml
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
class ReadingBoard:
    entries = []
    for row in readingXml.parse("settings/reading.xml").findall("attack"):
        selected = getattr(journal.entries, row.findtext("class"))(FACTORY_ARGUMENTS)
        entries.append(selected)
    def execute(current, envelope):
        for entry in current.entries:
            entry.execute(envelope)
class ReadingHandler(BaseHTTPRequestHandler):
    def do_GET(current):
        parsed = urlparse(current.path)
        current.params = parse_qs(parsed.query)
        return ReadingBoard().execute(current)
server = HTTPServer(("localhost", 0), ReadingHandler)
'''
XML = '<attacks><attack><class>SelectedEntry</class></attack><attack><class>PrintedEntry</class></attack></attacks>'


def shape(arguments='note=row.findtext("note")', *, field='note', driver=None, operations=None,
          xml=XML, provided=True, extra=''):
    source = (operations or OPERATIONS).replace('return current.note', 'return current.' + field)
    texts = {'journal.py': '"""Original author launcher note, not executed."""\n',
             'journal/__init__.py': '"""Original author namespace, not executed."""\n',
             'journal/entries.py': source + extra,
             'journal/reader.py': (driver or DRIVER).replace('FACTORY_ARGUMENTS', arguments)}
    fixtures = {path: ComplexOriginalFixture(path, text) for path, text in texts.items()}
    built = [fixture.build() for fixture in fixtures.values()]
    p = Program(tuple(unit.finish() for unit, _fact in built))
    cat, budget = catalogue(), Budget()
    raw = xml.encode('utf-8')
    config = AuxiliaryConfig('settings/reading.xml', raw, sha256(raw).hexdigest())
    b = ModelBindings(p, cat, budget, {unit.path: fact for unit, fact in built},
                      auxiliary_configs=(config,) if provided else ())
    fid = fixtures['journal/entries.py'].methods[('SelectedEntry', 'preview')]
    fn = b.functions[fid]
    expression = next(statement.expressions[0] for statement in fn.body if statement.kind == 'return')
    slots = SlotBindings(b)
    return SimpleNamespace(bindings=b, fn=fn, expression=expression, slots=slots,
                           helper=XmlScalarFields(b, slots), config=config)


class XmlScalarFieldChecks(unittest.TestCase):
    def test_registered_keyword_findtext_parameter_has_nullable_builtin_shape_and_real_config_ref(self):
        data = shape()
        self.assertTrue(data.bindings.python_http.dispatch.registries)
        proof = data.helper.proof(data.expression, data.fn)
        self.assertIsNotNone(proof)
        self.assertEqual(proof.role, 'null|str')
        self.assertTrue(any(data.config.sha256 in condition for condition in proof.conditions))
        plan = data.helper.plan(data.expression, data.fn)
        self.assertIsNotNone(plan)
        self.assertEqual(plan.labels[1:3], ('scalar', 'null|str'))
        self.assertFalse(plan.name)
        self.assertFalse(data.bindings.sources)
        # 即使该普通字段已由XML参数证明，item读取仍是另一个协议，不能套dot。
        from dataclasses import replace
        key = replace(data.expression, id=data.expression.id + '-key', kind='literal', args=(),
                      name='', atom=('str', 'note'), labels=())
        indexed = replace(data.expression, id=data.expression.id + '-item', name='',
                          args=(data.expression.args[0], key))
        self.assertIsNone(data.helper.proof(indexed, data.fn))
        self.assertIsNone(data.helper.plan(indexed, data.fn))

    def test_literal_findtext_default_and_positional_constructor_map_remain_string(self):
        for arguments in ('note=row.findtext("note", "Printed")', 'row.findtext("note", "Printed")'):
            with self.subTest(arguments=arguments):
                data = shape(arguments)
                proof = data.helper.proof(data.expression, data.fn)
                self.assertIsNotNone(proof)
                self.assertEqual(proof.role, 'str')

    def test_missing_metadata_does_not_silently_drop_none_and_omitted_init_default_is_null(self):
        data = shape(xml=XML)
        self.assertEqual(data.helper.proof(data.expression, data.fn).role, 'null|str')
        missing_default = shape(field='caption')
        self.assertEqual(missing_default.helper.proof(missing_default.expression, missing_default.fn).role, 'null')
        unit, _fn, evaluator, _evidence = value_fixture()
        result = evaluator.eval(slot(unit, mode='scalar', role='null|str', field='metadata'))
        self.assertEqual(result.types, frozenset(('null', 'str')))
        self.assertFalse(result.points)
        self.assertFalse(result.sources)
        self.assertIsNone(result.constants)

    def test_unknown_constructor_argument_unknown_default_and_fake_findtext_receiver_stay_unknown(self):
        for arguments in ('note=ordinary_value()', 'note=row.findtext("note", arbitrary_default)',
                          'note=other.findtext("note")', 'note=row.findtext(selected_name)',
                          'note=row.findtext("note"), caption=ordinary_value()'):
            with self.subTest(arguments=arguments):
                data = shape(arguments)
                self.assertIsNone(data.helper.proof(data.expression, data.fn))
                self.assertIsNone(data.helper.plan(data.expression, data.fn))

    def test_no_approved_selection_unknown_class_or_modified_xml_api_cannot_supply_field_type(self):
        for kwargs in ({'provided': False},
                       {'xml': XML.replace('PrintedEntry', 'UnknownEntry')},
                       {'driver': DRIVER + '\nreadingXml.Element.findtext = ordinary\n'}):
            with self.subTest(kwargs=kwargs):
                data = shape(**kwargs)
                self.assertIsNone(data.helper.plan(data.expression, data.fn))

    def test_second_explicit_constructor_unknown_init_effect_and_field_write_revoke_xml_assumption(self):
        for kwargs in ({'extra': '\nother = SelectedEntry(ordinary_value())\n'},
                       {'operations': OPERATIONS.replace('        current.note = note',
                           '        current.note = note\n        observe(current)')},
                       {'operations': OPERATIONS.replace('        return current.note',
                           '        current.note = "Printed override"\n        return current.note')}):
            with self.subTest(kwargs=kwargs):
                data = shape(**kwargs)
                self.assertIsNone(data.helper.plan(data.expression, data.fn))


if __name__ == '__main__':
    unittest.main()
