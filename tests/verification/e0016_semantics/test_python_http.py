"""原创HTTP入口/静态实例IR；不lower或运行目标源码，不把命名相似当来源。"""
import ast
from dataclasses import replace
from hashlib import sha256
import unittest

from security_engine.rules.bindings import ModelBindings
from security_engine.rules.catalog import Catalogue
from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.python_http import collect, HttpRelations, REQUEST, INSTANCE_PREFIX
from security_engine.semantics.ir import Function, Origin, Parameter
from security_engine.semantics.limits import Budget
from security_engine.source import prepare_owned
from verification.security_engine_v2.e0007.support import Unit, program


TEXT = '''from http.server import BaseHTTPRequestHandler, HTTPServer
class StreamPanel(BaseHTTPRequestHandler):
    def do_REVIEW(current):
        return current.path
    def helper(current):
        return current.path
class PlainPanel:
    def do_REVIEW(current):
        return current.path
class StorageHost:
    def __init__(current):
        current.database = None
'''


def owned(text=TEXT, path='http_panel.py'):
    unit = Unit(path)
    raw = text.encode('utf-8')
    binding = dict(unit.source.prepared.binding)
    ref = {**unit.source.content.as_dict(), 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}
    unit.source = prepare_owned({**binding, 'files': [{'path': path, 'language_hint': 'python', 'content_ref': ref}]}, path, raw)
    unit.origin = Origin('file', path, unit.source.sha256)
    return unit


def locate(unit, text):
    start = unit.source.data.index(text.encode('utf-8'))
    return Origin('span', unit.path, unit.source.sha256,
                  tuple(unit.source.span(start, start + len(text.encode('utf-8'))).items()))


def class_(unit, name, base=None, method_names=('do_REVIEW', 'helper'), *, body_factory=None):
    original = unit.origin
    unit.origin = locate(unit, 'class ' + name)
    identity = unit.path + ':class:' + name
    methods = []
    for method in method_names:
        fid = identity + ':' + method
        params = (Parameter('current', 'positional', unit.origin),)
        body = tuple(body_factory(unit, method) if body_factory else
                     (unit.stmt('return', (unit.member(unit.name('current'), 'path'),)),))
        unit.functions.append(Function(fid, unit.path, method, 'python', identity, unit.origin, params, body))
        methods.append(unit.stmt('function', targets=(unit.name(method),), name=fid))
    unit.functions.append(Function(identity, unit.path, name, 'python', unit.module, unit.origin,
                                   (), tuple(methods), 'class_body', unknowns=('class_creation_unknown',)))
    unit.body.append(unit.stmt('class', (base,) if base else (), (unit.name(name),), name=identity))
    unit.origin = original
    return identity


def build(*, registered=True, fake=False, overwritten=False):
    unit = owned()
    unit.import_('BaseHTTPRequestHandler', 'http.server', 'BaseHTTPRequestHandler')
    unit.import_('HTTPServer', 'http.server', 'HTTPServer')
    reader = class_(unit, 'StreamPanel', unit.name('BaseHTTPRequestHandler'))
    plain = class_(unit, 'PlainPanel', method_names=('do_REVIEW',))
    if overwritten:
        unit.assign('BaseHTTPRequestHandler', unit.literal('ordinary replacement'))
    if registered:
        unit.assign('running', unit.call(unit.name('HTTPServer'), unit.literal('local endpoint'),
                                        unit.name('PlainPanel' if fake else 'StreamPanel')))
    p = program(unit)
    facts = {unit.path: {'python_http': collect(ast.parse(TEXT), Budget())}}
    b = ModelBindings(p, Catalogue((), (), 'a' * 64, 'b' * 64), Budget(), facts)
    helper = getattr(b, 'python_http', None) or HttpRelations(b)
    helper.bind()
    return unit, b, helper, reader, plain


class HttpBindingTests(unittest.TestCase):
    def test_http_server_second_slot_activates_actual_inherited_handler(self):
        _unit, b, helper, reader, _plain = build()
        fn = b.functions[reader + ':do_REVIEW']
        field = fn.body[0].expressions[0]
        self.assertEqual(helper.role(field, fn), REQUEST + '.path')
        self.assertTrue(helper.conditions(field, fn))
        self.assertIn(reader, helper.handler_servers)

    def test_subclass_without_registration_is_not_request_source(self):
        _unit, b, helper, reader, _plain = build(registered=False)
        fn = b.functions[reader + ':do_REVIEW']
        self.assertIsNone(helper.role(fn.body[0].expressions[0], fn))

    def test_similar_do_method_and_path_on_plain_object_is_not_request(self):
        _unit, b, helper, _reader, plain = build(fake=True)
        fn = b.functions[plain + ':do_REVIEW']
        self.assertIsNone(helper.role(fn.body[0].expressions[0], fn))
        self.assertFalse(helper.handler_servers)

    def test_shadowed_import_does_not_grant_inheritance(self):
        _unit, b, helper, reader, _plain = build(overwritten=True)
        fn = b.functions[reader + ':do_REVIEW']
        self.assertIsNone(helper.role(fn.body[0].expressions[0], fn))

    def test_non_dispatch_method_cannot_read_initial_request_path_as_source(self):
        _unit, b, helper, reader, _plain = build()
        fn = b.functions[reader + ':helper']
        self.assertIsNone(helper.role(fn.body[0].expressions[0], fn))

    def test_plain_method_first_slot_is_not_arbitrary_second_parameter(self):
        _unit, b, helper, _reader, plain = build()
        fn = b.functions[plain + ':do_REVIEW']
        first = fn.body[0].expressions[0].args[0]
        self.assertEqual(helper.role(first, fn), INSTANCE_PREFIX + plain)

    def test_fixed_request_field_write_before_read_is_rejected(self):
        _unit, b, helper, reader, _plain = build()
        fn = b.functions[reader + ':do_REVIEW']
        field = fn.body[0].expressions[0]
        helper.field_writes[(reader, 'path')] = [(field, fn.id, fn.body[0])]
        self.assertIsNone(helper.role(field, fn))

    def test_params_spelling_is_never_a_request_source(self):
        _unit, b, helper, reader, _plain = build()
        fn = b.functions[reader + ':do_REVIEW']
        self.assertIsNone(helper.role(replace(fn.body[0].expressions[0], name='params'), fn))

    def test_dynamic_setattr_disables_field_identity(self):
        _unit, b, helper, reader, _plain = build()
        fn = b.functions[reader + ':do_REVIEW']
        helper.blocked_fields.add((reader, '*'))
        self.assertIsNone(helper.role(fn.body[0].expressions[0], fn))


class HttpAstBoundaryTests(unittest.TestCase):
    def test_metaclass_header_is_not_plain(self):
        facts = collect(ast.parse('class View(Base, metaclass=Unknown):\n    pass\n'), Budget())
        self.assertFalse(facts['classes']['View']['plain_header'])

    def test_class_decorator_is_not_plain(self):
        facts = collect(ast.parse('@decorate\nclass View(Base):\n    pass\n'), Budget())
        self.assertFalse(facts['classes']['View']['plain_header'])

    def test_descriptor_hook_is_not_plain(self):
        facts = collect(ast.parse('class View(Base):\n    def __getattr__(current,key):\n        return None\n'), Budget())
        self.assertFalse(facts['classes']['View']['plain_instance'])

    def test_class_reassignment_removes_header_fact(self):
        facts = collect(ast.parse('class View(Base):\n    pass\nView = replacement\n'), Budget())
        self.assertNotIn('View', facts['classes'])

    def test_multiple_base_protocol_is_not_guessed(self):
        facts = collect(ast.parse('class View(Base, Other):\n    pass\n'), Budget())
        self.assertFalse(facts['classes']['View']['plain_header'])

    def test_custom_new_protocol_is_not_plain_instance(self):
        facts = collect(ast.parse('class View(Base):\n    def __new__(cls):\n        return None\n'), Budget())
        self.assertFalse(facts['classes']['View']['plain_instance'])

    def test_alias_assignment_to_attribute_hook_is_not_plain(self):
        facts = collect(ast.parse('class View(Base):\n    __getattribute__ = unknown\n'), Budget())
        self.assertFalse(facts['classes']['View']['plain_instance'])

    def test_module_class_member_mutation_removes_static_class_fact(self):
        facts = collect(ast.parse('class View(Base):\n    pass\nView.route = replacement\n'), Budget())
        self.assertNotIn('View', facts['classes'])


class StaticDatabaseFieldTests(unittest.TestCase):
    def shape(self, *, rewrite=False, conditional=False, modified_driver=False):
        unit = owned()
        unit.import_('storage_driver', 'sqlite3', namespace=True)

        def body(current, _name):
            write = current.stmt('assign', (current.call(current.member(current.name('storage_driver'), 'connect'),
                                                         current.literal('local-state')),),
                                 (current.member(current.name('current'), 'database'),))
            return (current.stmt('if', (current.name('condition'),), body=(write,)),) if conditional else (write,)

        identity = class_(unit, 'StorageHost', method_names=('__init__',), body_factory=body)
        if modified_driver:
            unit.body.append(unit.stmt('assign', (unit.literal('changed'),),
                              (unit.member(unit.name('storage_driver'), 'connect'),)))
        if rewrite:
            unit.origin = locate(unit, 'class StorageHost')
            fid = identity + ':replace_database'
            write = unit.stmt('assign', (unit.literal('ordinary value'),),
                              (unit.member(unit.name('current'), 'database'),))
            fn = Function(fid, unit.path, 'replace_database', 'python', identity, unit.origin,
                          (Parameter('current', 'positional', unit.origin),), (write,))
            unit.functions.append(fn)
            for index, old in enumerate(unit.functions):
                if old.id == identity:
                    declaration = unit.stmt('function', targets=(unit.name('replace_database'),), name=fid)
                    unit.functions[index] = replace(old, body=(*old.body, declaration))
            text = TEXT + '\n'
            facts = collect(ast.parse(text), Budget())
            facts['classes']['StorageHost']['method_names'] += ('replace_database',)
        else:
            facts = collect(ast.parse(TEXT), Budget())
        b = ModelBindings(program(unit), catalogue(), Budget(), {unit.path: {'python_http': facts}})
        helper = getattr(b, 'python_http', None) or HttpRelations(b)
        helper.bind()
        return unit, b, helper, identity

    def test_explicit_init_assignment_proves_connection_field_identity(self):
        _unit, _b, helper, identity = self.shape()
        self.assertEqual(helper.field_role(identity, 'database'), 'sqlite3.connection')

    def test_database_field_spelling_alone_is_not_identity(self):
        _unit, _b, helper, identity = self.shape()
        self.assertIsNone(helper.field_role(identity, 'connection'))

    def test_other_method_rewrite_invalidates_constructor_field(self):
        _unit, _b, helper, identity = self.shape(rewrite=True)
        self.assertIsNone(helper.field_role(identity, 'database'))

    def test_conditional_initialization_cannot_become_certain_field(self):
        _unit, _b, helper, identity = self.shape(conditional=True)
        self.assertIsNone(helper.field_role(identity, 'database'))

    def test_mutated_approved_driver_cannot_restore_connection_identity(self):
        _unit, _b, helper, identity = self.shape(modified_driver=True)
        self.assertIsNone(helper.field_role(identity, 'database'))


if __name__ == '__main__':
    unittest.main()
