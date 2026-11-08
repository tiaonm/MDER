"""原创XML→真正rest/kwargs/super构造→最终字段的作者资料，不执行源码或lower。"""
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
from verification.e0021_metadata_values.test_real_chains import MetadataOriginalFixture


OPERATIONS = '''import os
import urllib.parse as textUrls
class EntryBase:
    def __init__(current, route, link, caption=None):
        current.route = route
        current.link = link
        current.caption = caption
    def execute(current, envelope):
        return current.preview(envelope)
    def preview(current, envelope):
        return None
class SelectedEntry(EntryBase):
    def __init__(current, *arguments, **keywords):
        super().__init__(*arguments, **keywords)
        topic = "Printed book"
        marker = "Print edition" if os.name != "nt" else "Reading edition"
        marker = textUrls.quote_plus(marker)
        current.link = "{}?topic={}{}".format(current.route, topic, marker)
    def preview(current, envelope):
        return current.link
class PrintedEntry(EntryBase):
    def preview(current, envelope):
        return current.link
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


def shape(*, operations=OPERATIONS, arguments='route=row.findtext("route"), link=row.findtext("link")',
          field='link', driver=DRIVER):
    operations = operations.replace('return current.link', 'return current.' + field)
    texts = {'journal.py': '"""Original constructor author launcher, not executed."""\n',
             'journal/__init__.py': '"""Original constructor author namespace."""\n',
             'journal/entries.py': operations, 'journal/reader.py': driver.replace('FACTORY_ARGUMENTS', arguments)}
    fixtures = {path: MetadataOriginalFixture(path, text) for path, text in texts.items()}
    built = [fixture.build() for fixture in fixtures.values()]
    program = Program(tuple(unit.finish() for unit, _facts in built))
    cat, budget = catalogue(), Budget()
    raw = XML.encode('utf-8')
    config = AuxiliaryConfig('settings/reading.xml', raw, sha256(raw).hexdigest())
    bindings = ModelBindings(program, cat, budget, {unit.path: facts for unit, facts in built}, auxiliary_configs=(config,))
    fixture = fixtures['journal/entries.py']
    function = bindings.functions[fixture.methods[('SelectedEntry', 'preview')]]
    expression = next(statement.expressions[0] for statement in function.body if statement.kind == 'return')
    slots = SlotBindings(bindings)
    return SimpleNamespace(bindings=bindings, fixture=fixture, function=function, expression=expression,
                           helper=XmlScalarFields(bindings, slots))


class ConstructorMetadataChecks(unittest.TestCase):
    def test_true_rest_kwargs_and_super_ir_are_kept_not_replaced_by_no_override(self):
        data = shape()
        fn = data.bindings.functions[data.fixture.methods[('SelectedEntry', '__init__')]]
        self.assertEqual([(parameter.name, parameter.kind) for parameter in fn.parameters],
                         [('current', 'positional'), ('arguments', 'vararg'), ('keywords', 'kwarg')])
        call = fn.body[0].expressions[0]
        self.assertEqual(call.labels, ('*', '**'))
        self.assertEqual([argument.kind for argument in call.args[1:]], ['name', 'name'])
        self.assertEqual(call.args[0].name, '__init__')
        self.assertEqual(call.args[0].args[0].args[0].name, 'super')
        self.assertTrue(data.bindings.python_http.dispatch.registries)

    def test_super_then_local_conditional_quote_and_format_prove_final_string(self):
        data = shape()
        proof = data.helper.proof(data.expression, data.function)
        self.assertIsNotNone(proof)
        self.assertEqual(proof.role, 'str')
        plan = data.helper.plan(data.expression, data.function)
        self.assertIsNotNone(plan)
        self.assertEqual(plan.labels[1:3], ('scalar', 'str'))
        self.assertFalse(plan.name)
        self.assertFalse(data.bindings.sources)

    def test_inherited_nullable_and_omitted_none_default_are_not_dropped(self):
        for field, expected in (('route', 'null|str'), ('caption', 'null')):
            with self.subTest(field=field):
                data = shape(field=field)
                self.assertEqual(data.helper.proof(data.expression, data.function).role, expected)

    def test_real_positional_rest_maps_to_parent_parameters(self):
        data = shape(arguments='row.findtext("route"), row.findtext("link", "Printed")')
        self.assertEqual(data.helper.proof(data.expression, data.function).role, 'str')
        explicit = OPERATIONS.replace('current, *arguments, **keywords', 'current, route, *arguments, **keywords')
        explicit = explicit.replace('super().__init__(*arguments, **keywords)',
                                    'super().__init__(route, *arguments, **keywords)')
        for arguments in ('row.findtext("route"), row.findtext("link", "Printed")',
                          'route=row.findtext("route"), link=row.findtext("link")'):
            with self.subTest(arguments=arguments):
                data = shape(operations=explicit, arguments=arguments)
                self.assertEqual(data.helper.proof(data.expression, data.function).role, 'str')

    def test_last_plain_override_none_replaces_base_nullable_or_child_string(self):
        operations = OPERATIONS.replace('        current.link = "{}?topic={}{}".format(current.route, topic, marker)',
            '        current.link = "{}?topic={}{}".format(current.route, topic, marker)\n        current.link = None')
        data = shape(operations=operations)
        self.assertEqual(data.helper.proof(data.expression, data.function).role, 'null')

    def test_conditional_override_keeps_nullable_union_instead_of_old_base_value(self):
        operations = OPERATIONS.replace('        current.link = "{}?topic={}{}".format(current.route, topic, marker)',
            '        current.link = None if os.name == "nt" else "Printed"')
        data = shape(operations=operations)
        self.assertEqual(data.helper.proof(data.expression, data.function).role, 'null|str')

    def test_rebound_pack_duplicate_forward_and_missing_forward_are_not_transparent(self):
        for forwarded in ('        arguments = "Rebound"\n        super().__init__(*arguments, **keywords)',
                          '        super().__init__(*arguments, **keywords, **keywords)',
                          '        super().__init__(*arguments, **keywords)\n        super().__init__(*arguments, **keywords)',
                          '        super().__init__(*arguments)'):
            with self.subTest(forwarded=forwarded):
                data = shape(operations=OPERATIONS.replace('        super().__init__(*arguments, **keywords)', forwarded))
                self.assertIsNone(data.helper.plan(data.expression, data.function))

    def test_unknown_super_or_opaque_call_is_not_ignored_even_after_a_known_write(self):
        for operations in (OPERATIONS.replace('super().__init__(*arguments, **keywords)',
                                              'other_constructor(*arguments, **keywords)'),
                           OPERATIONS.replace('        marker = textUrls.quote_plus(marker)',
                                              '        marker = unknown_quote(marker)'),
                           OPERATIONS.replace('    def preview(current, envelope):\n        return current.link',
                                              '        observe(current)\n    def preview(current, envelope):\n        return current.link', 1)):
            with self.subTest(operations=operations):
                data = shape(operations=operations)
                self.assertIsNone(data.helper.plan(data.expression, data.function))

    def test_quote_options_and_format_protocol_cannot_be_guessed_from_return_spelling(self):
        for replacement in ('textUrls.quote_plus(current.route)',
                            'textUrls.quote_plus(marker, encoding="custom-metadata-codec")',
                            'textUrls.quote_plus(marker, errors="custom-metadata-handler")'):
            with self.subTest(replacement=replacement):
                data = shape(operations=OPERATIONS.replace('textUrls.quote_plus(marker)', replacement))
                self.assertIsNone(data.helper.plan(data.expression, data.function))
        data = shape(operations=OPERATIONS.replace('"{}?topic={}{}".format', '"{0.path}".format'))
        self.assertIsNone(data.helper.plan(data.expression, data.function))

    def test_unknown_inheritance_descriptor_or_explicit_second_constructor_stays_unknown(self):
        variants = (OPERATIONS.replace('class EntryBase:', 'class EntryBase(UnknownBase):'),
            OPERATIONS.replace('class EntryBase:',
                'class EntryBase:\n    @property\n    def link(current):\n        return "Descriptor"'),
            OPERATIONS.replace('    def __init__(current, *arguments, **keywords):',
                '    @classmethod\n    def __init__(current, *arguments, **keywords):'),
            OPERATIONS + '\nother = SelectedEntry("Printed route", "Printed link")\n')
        for operations in variants:
            with self.subTest(operations=operations):
                data = shape(operations=operations)
                self.assertIsNone(data.helper.plan(data.expression, data.function))

    def test_definition_time_unknown_default_is_not_skipped_by_explicit_constructor_value(self):
        for default in ('opaque_default()', '[]', 'unknown_default'):
            for supplied in (False, True):
                with self.subTest(default=default, supplied=supplied):
                    operations = OPERATIONS.replace('route, link, caption=None',
                                                     'route, link, caption=' + default)
                    arguments = 'route=row.findtext("route"), link=row.findtext("link")'
                    if supplied:
                        arguments += ', caption="Printed explicit value"'
                    data = shape(operations=operations, arguments=arguments)
                    self.assertIsNone(data.helper.plan(data.expression, data.function))
        safe = shape(arguments='route=row.findtext("route"), link=row.findtext("link"), caption="Printed"')
        self.assertEqual(safe.helper.proof(safe.expression, safe.function).role, 'str')
        own_only = OPERATIONS.replace('route, link, caption=None', 'route, link, caption=opaque_default()')
        begin = own_only.index('        super().__init__(*arguments, **keywords)')
        end = own_only.index('    def preview(current, envelope):\n        return current.link', begin)
        own_only = own_only[:begin] + '        current.link = "Printed own field"\n' + own_only[end:]
        independent = shape(operations=own_only)
        self.assertIsNone(independent.helper.plan(independent.expression, independent.function))


if __name__ == '__main__':
    unittest.main()
