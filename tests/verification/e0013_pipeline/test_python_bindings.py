"""Python模块选择/真实接收者的私有绑定回归；不调用lower或项目代码。"""
from dataclasses import replace
import ast
from pathlib import Path
import unittest

from security_engine.development.catalogue_i3 import catalogue
from verification.security_engine_v2.e0007.support import Unit, bindings


class PythonBindingTests(unittest.TestCase):
    def branch_imports(self, u, drivers, *, closed=True):
        statements = []
        for driver in drivers:
            u.import_('database', driver, namespace=True)
            statements.append(u.body.pop())
        tail = (statements[-1],) if closed else ()
        pending = statements[:-1] if closed else statements
        for statement in reversed(pending):
            tail = (u.stmt('if', (u.name('selected_backend'),), body=(statement,), alternate=tail),)
        u.body.extend(tail)

    def project(self, drivers=('sqlite3', 'psycopg2', 'pymysql', 'pymssql', 'cx_Oracle'), *, closed=True):
        u = Unit('db_selection.py')
        self.branch_imports(u, drivers, closed=closed)
        u.assign('connection', u.call(u.member(u.name('database'), 'connect'), u.literal('development')))
        u.assign('cursor', u.call(u.member(u.name('connection'), 'cursor')))
        use = u.call(u.member(u.name('cursor'), 'execute'), u.literal('SELECT 1'), u.obj())
        u.define('read', (), (u.stmt('return', (use,)),))
        return u, use

    def link(self, u, *extra):
        b = bindings(u, *extra, catalogue=catalogue())
        transformed = b.transform()
        return b, transformed

    def test_all_approved_closed_driver_branches_share_dbapi_cursor_execute(self):
        u, call = self.project()
        b, _ = self.link(u)
        self.assertEqual(b.calls[call.id]['target'], 'dbapi.cursor.execute')
        self.assertEqual(b.calls[call.id]['model']['rule'], 'native.sql')
        self.assertEqual(b.calls[call.id]['model']['argument'], 0)
        self.assertTrue(any('paramstyle' in c for c in b.calls[call.id]['conditions']))

    def test_closed_subset_is_independent_of_configuration_branch_order(self):
        for drivers in (('psycopg2', 'sqlite3'), ('cx_Oracle', 'pymssql', 'pymysql')):
            with self.subTest(drivers=drivers):
                u, call = self.project(drivers)
                self.assertEqual(self.link(u)[0].calls[call.id]['target'], 'dbapi.cursor.execute')

    def test_unapproved_driver_branch_cannot_become_dbapi_family(self):
        u, call = self.project(('sqlite3', 'ordinary_database'))
        self.assertNotIn(call.id, self.link(u)[0].calls)

    def test_external_dbapi_spelling_is_not_the_reserved_driver_family_identity(self):
        u = Unit('ordinary.py'); u.import_('database', 'dbapi', namespace=True)
        u.assign('connection', u.call(u.member(u.name('database'), 'connect')))
        u.assign('cursor', u.call(u.member(u.name('connection'), 'cursor')))
        use = u.call(u.member(u.name('cursor'), 'execute'), u.literal('SELECT 1'))
        u.body.append(u.stmt('eval', (use,)))
        self.assertNotIn(use.id, self.link(u)[0].calls)

    def test_missing_else_does_not_prove_import_on_all_paths(self):
        u, call = self.project(('sqlite3', 'psycopg2'), closed=False)
        self.assertNotIn(call.id, self.link(u)[0].calls)

    def test_mixed_object_definition_cannot_become_dbapi_import(self):
        u, call = self.project(('sqlite3', 'psycopg2'))
        u.assign('database', u.obj())
        self.assertNotIn(call.id, self.link(u)[0].calls)

    def test_python_named_expression_overwrite_is_a_real_definition(self):
        u, call = self.project(('sqlite3', 'psycopg2'))
        u.body.append(u.stmt('eval', (u.x('assign_expr', u.name('database'), u.obj()),)))
        self.assertNotIn(call.id, self.link(u)[0].calls)

    def test_namespace_parameter_shadow_does_not_inherit_module_driver(self):
        u, _ = self.project(('sqlite3', 'psycopg2'))
        use = u.call(u.member(u.call(u.member(u.name('database'), 'connect')), 'cursor'))
        u.define('ordinary', ('database',), (u.stmt('return', (use,)),))
        b, _ = self.link(u)
        self.assertNotIn(use.id, b.calls)

    def test_connection_receiver_reassignment_prevents_execute_identity(self):
        u, call = self.project(('sqlite3', 'psycopg2'))
        u.assign('connection', u.obj())
        self.assertNotIn(call.id, self.link(u)[0].calls)

    def test_star_import_cannot_resurrect_known_driver_alias(self):
        u, call = self.project(('sqlite3', 'psycopg2'))
        u.import_('*', 'unknown_exports', '*')
        self.assertNotIn(call.id, self.link(u)[0].calls)

    def test_project_local_driver_module_is_not_external_approved_driver(self):
        u, call = self.project(('sqlite3', 'psycopg2'))
        replacement = Unit('psycopg2.py')
        self.assertNotIn(call.id, self.link(u, replacement)[0].calls)

    def test_mutated_abstract_connect_member_does_not_keep_constructor_identity(self):
        u, call = self.project(('sqlite3', 'psycopg2'))
        u.body.append(u.stmt('assign', (u.literal('replacement'),), (u.member(u.name('database'), 'connect'),)))
        self.assertNotIn(call.id, self.link(u)[0].calls)

    def test_concrete_driver_connect_rewrite_does_not_revive_in_family_alias(self):
        u, call = self.project(('sqlite3', 'psycopg2'))
        u.import_('pg', 'psycopg2', namespace=True)
        u.body.append(u.stmt('assign', (u.literal('replacement'),), (u.member(u.name('pg'), 'connect'),)))
        self.assertNotIn(call.id, self.link(u)[0].calls)

    def test_cursor_member_rewrite_invalidates_sql_sink(self):
        u, call = self.project(('sqlite3', 'psycopg2'))
        u.body.append(u.stmt('assign', (u.literal('replacement'),), (u.member(u.name('cursor'), 'execute'),)))
        self.assertNotIn(call.id, self.link(u)[0].calls)

    def test_ordinary_execute_member_is_not_dbapi_identity(self):
        u = Unit('ordinary.py'); u.assign('cursor', u.obj())
        use = u.call(u.member(u.name('cursor'), 'execute'), u.literal('SELECT 1'))
        u.body.append(u.stmt('eval', (use,)))
        self.assertNotIn(use.id, self.link(u)[0].calls)

    def test_common_cursor_query_is_not_invented_for_all_dbapi_drivers(self):
        u, _ = self.project(('sqlite3', 'psycopg2'))
        use = u.call(u.member(u.name('cursor'), 'query'), u.literal('SELECT 1'))
        u.body.append(u.stmt('eval', (use,)))
        self.assertNotIn(use.id, self.link(u)[0].calls)

    def test_from_os_popen_nested_read_binds_actual_command_call_only(self):
        u = Unit('command.py'); u.import_('run', 'os', 'popen')
        command = u.call(u.name('run'), u.literal('printf readme'))
        read = u.call(u.member(command, 'read')); u.body.append(u.stmt('eval', (read,)))
        b, _ = self.link(u)
        self.assertEqual(b.calls[command.id]['target'], 'os.popen')
        self.assertEqual(b.calls[command.id]['model']['rule'], 'native.command')
        self.assertNotIn(read.id, b.calls)

    def test_shadowed_popen_is_not_external_command_model(self):
        u = Unit('command.py'); u.import_('popen', 'os', 'popen')
        u.assign('popen', u.obj()); use = u.call(u.name('popen'), u.literal('readme'))
        u.body.append(u.stmt('eval', (use,)))
        self.assertNotIn(use.id, self.link(u)[0].calls)

    def test_format_template_receiver_is_the_first_actual_slot(self):
        u = Unit('format.py')
        use = u.call(u.member(u.literal('SELECT {}'), 'format'), u.literal('1'))
        u.body.append(u.stmt('eval', (use,)))
        b, p = self.link(u)
        self.assertEqual(b.calls[use.id]['target'], 'builtin.str.literal.format')
        calls = [x for f in p.functions for s in f.body for x in self.walk_exprs(s.expressions) if x.id == use.id]
        self.assertEqual(calls[0].args[1].atom, ('str', 'SELECT {}'))
        self.assertEqual(calls[0].labels, ('', ''))
        self.assertTrue(any('受限字面字段' in c for c in b.calls[use.id]['conditions']))

    @staticmethod
    def walk_exprs(items):
        pending = list(items)
        while pending:
            item = pending.pop(); yield item; pending.extend(item.args)

    def test_bound_format_method_alias_does_not_misidentify_method_as_template(self):
        u = Unit('format.py'); u.assign('formatter', u.member(u.literal('SELECT {}'), 'format'))
        use = u.call(u.name('formatter'), u.literal('1')); u.body.append(u.stmt('eval', (use,)))
        self.assertNotIn(use.id, self.link(u)[0].calls)

    def test_python_lowerer_source_is_syntax_only_checked_not_executed(self):
        root = Path(__file__).resolve().parents[3]
        source = root/'src/security_engine/semantics/lowering/python.py'
        tree = ast.parse(source.read_text('utf-8'), filename=str(source))
        strings = {n.value for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
        self.assertTrue({'slice_read', 'comprehension', 'comprehension_effects_unknown'} <= strings)

    def test_comprehension_possible_walrus_write_revokes_strict_request_role(self):
        u = Unit('walrus_request.py'); u.import_('path', 'django.urls', 'path')
        marker = u.x('assign_expr', u.name('incoming'),
                     u.x('unknown', name='comprehension_binding_unknown'))
        comp = u.x('comprehension', u.x('array', u.literal('readme')), marker, labels=('ListComp', 'sync'))
        source = u.x('field', u.member(u.name('incoming'), 'POST'), u.literal('document'))
        fn = u.define('handler', ('incoming',), (u.stmt('eval', (comp,)),
                      u.stmt('return', (u.call(u.name('open'), source),))))
        u.body.append(u.stmt('eval', (u.call(u.name('path'), u.literal('/readme'), u.name('handler')),)))
        b, _ = self.link(u)
        self.assertNotIn(b.resolver.cell(fn.id, 'incoming'), b.parameter_roles)
        self.assertFalse(any(row['function_id'] == fn.id for row in b.sources.values()))

    def test_python_walrus_local_shadow_does_not_reuse_module_request_import(self):
        u = Unit('walrus_shadow.py'); u.import_('request', 'flask', 'request')
        source = u.x('field', u.member(u.name('request'), 'args'), u.literal('document'))
        write = u.x('assign_expr', u.name('request'), u.obj())
        fn = u.define('ordinary', (), (u.stmt('return', (u.call(u.name('open'), source),)), u.stmt('eval', (write,))))
        b, _ = self.link(u)
        self.assertEqual(b.resolver.cell(fn.id, 'request'), fn.id + '#request')
        self.assertFalse(any(row['function_id'] == fn.id for row in b.sources.values()))

    def test_walrus_explicit_global_uses_original_module_cell_priority(self):
        u = Unit('walrus_global.py'); u.import_('request', 'flask', 'request')
        marker = u.x('assign_expr', u.name('request'), u.x('unknown', name='comprehension_binding_unknown'))
        fn = u.define('ordinary', (), (u.stmt('eval', (u.x('comprehension', u.x('array'), marker,
                                                       labels=('ListComp', 'sync')),)),))
        u.functions[-1] = replace(fn, globals=('request',))
        b, _ = self.link(u)
        self.assertEqual(b.resolver.cell(fn.id, 'request'), u.module + '#request')
        self.assertFalse(b.qualify(u.name('request'), b.functions[fn.id]))
