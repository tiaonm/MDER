"""含父包的真实导入形态回归；手工私有 IR 不冒充 lower 或原生验收。"""
from dataclasses import replace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.semantics.ir import Diagnostic
from ..e0007.support import Unit, bindings


class PythonRouteNamespaceTests(unittest.TestCase):
    def project(self, *, alias=False, absolute=False, register=True, rebound_parameter=False):
        # 正例必须同时提供父包与子模块，不能用缺失 __init__.py 的简化集合掩盖原缺陷。
        package = Unit('pkg/__init__.py')
        handlers = Unit('pkg/handlers.py')
        handlers.import_('os', 'os', namespace=True)
        handlers.import_('requests', 'requests', namespace=True)

        def posted(key):
            # 此字段节点对应 incoming.POST[静态键]；参数拼写不承担框架身份依据。
            return handlers.x('field', handlers.member(handlers.name('incoming'), 'POST'), handlers.literal(key))

        path_input = posted('document')
        joined = handlers.call(handlers.member(handlers.member(handlers.name('os'), 'path'), 'join'),
                               handlers.literal('/srv/documents'), path_input)
        opened = handlers.call(handlers.name('open'), joined)
        body = [handlers.stmt('return', (opened,))]
        if rebound_parameter:
            body.insert(0, handlers.stmt('assign', (handlers.obj(),), (handlers.name('incoming'),)))
        document = handlers.define('read_document', ('incoming',), tuple(body))
        url_input = posted('destination')
        fetched = handlers.call(handlers.member(handlers.name('requests'), 'get'), url_input)
        remote = handlers.define('read_remote', ('incoming',), (handlers.stmt('return', (fetched,)),))
        routes = Unit('pkg/routes.py')
        routes.import_('path', 'django.urls', 'path')
        if absolute:
            routes.import_('handlers', 'pkg.handlers', namespace=True)
        else:
            routes.import_('handlers', None, 'handlers', level=1)
        receiver = 'handlers'
        if alias:
            routes.assign('callbacks', routes.name('handlers'))
            receiver = 'callbacks'
        callbacks = (routes.member(routes.name(receiver), 'read_document'),
                     routes.member(routes.name(receiver), 'read_remote'))
        if register:
            calls = tuple(routes.call(routes.name('path'), routes.literal(endpoint), callback)
                          for endpoint, callback in zip(('documents/', 'remote/'), callbacks))
            routes.assign('urlpatterns', routes.x('array', *calls))
        return package, handlers, routes, document, remote, opened, fetched, joined

    def bind(self, project, *extra):
        package, handlers, routes, *_ = project
        linked = bindings(package, handlers, routes, *extra, catalogue=catalogue())
        linked.transform()
        return linked

    def assert_registered(self, linked, project):
        for fn in project[3:5]:
            cell = linked.resolver.cell(fn.id, 'incoming')
            self.assertEqual(linked.parameter_roles[cell][0], 'django.request')
            self.assertTrue(any(s['function_id'] == fn.id for s in linked.sources.values()))
        self.assertEqual(linked.calls[project[5].id]['model']['rule'], 'native.path')
        self.assertEqual(linked.calls[project[6].id]['target'], 'requests.get')
        self.assertEqual(linked.calls[project[7].id]['target'], 'os.path.join')

    def assert_unregistered(self, linked, project):
        for fn in project[3:5]:
            self.assertNotIn(linked.resolver.cell(fn.id, 'incoming'), linked.parameter_roles)
        self.assertFalse(any(s['function_id'] in {f.id for f in project[3:5]} for s in linked.sources.values()))

    def test_relative_child_with_parent_package_binds_post_path_and_url_models(self):
        project = self.project()
        self.assert_registered(self.bind(project), project)

    def test_namespace_alias_retains_exact_child_and_handler_identity(self):
        project = self.project(alias=True)
        self.assert_registered(self.bind(project), project)

    def test_explicit_absolute_namespace_alias_is_supported_without_name_heuristic(self):
        project = self.project(absolute=True)
        self.assert_registered(self.bind(project), project)

    def test_parent_package_unrelated_binding_does_not_hide_unique_child(self):
        project = self.project()
        project[0].assign('version', project[0].literal('development'))
        self.assert_registered(self.bind(project), project)

    def test_unregistered_plain_function_does_not_gain_request_identity(self):
        project = self.project(register=False)
        self.assert_unregistered(self.bind(project), project)

    def test_rebound_import_namespace_is_not_a_handler_reference(self):
        project = self.project()
        project[2].assign('handlers', project[2].obj())
        self.assert_unregistered(self.bind(project), project)

    def test_rebound_namespace_alias_is_not_revived_by_original_import(self):
        project = self.project(alias=True)
        project[2].assign('callbacks', project[2].obj())
        self.assert_unregistered(self.bind(project), project)

    def test_missing_child_module_keeps_handler_unknown(self):
        project = self.project()
        linked = bindings(project[0], project[2], catalogue=catalogue())
        linked.transform()
        self.assertFalse(linked.parameter_roles)
        self.assertFalse(linked.sources)

    def test_file_and_package_child_collision_is_not_arbitrarily_selected(self):
        project = self.project()
        duplicate = Unit('pkg/handlers/__init__.py')
        duplicate.define('read_document', ('incoming',), ())
        duplicate.define('read_remote', ('incoming',), ())
        self.assert_unregistered(self.bind(project, duplicate), project)

    def test_package_same_name_value_prevents_child_fallback(self):
        project = self.project()
        project[0].assign('handlers', project[0].obj())
        self.assert_unregistered(self.bind(project), project)

    def test_package_same_name_function_prevents_child_fallback(self):
        project = self.project()
        project[0].define('handlers', ('value',), ())
        self.assert_unregistered(self.bind(project), project)

    def test_package_dynamic_getattr_prevents_child_identity_guess(self):
        project = self.project()
        project[0].define('__getattr__', ('name',), ())
        self.assert_unregistered(self.bind(project), project)

    def test_package_star_import_prevents_child_identity_guess(self):
        project = self.project()
        project[0].import_('*', 'unknown_exports', '*')
        self.assert_unregistered(self.bind(project), project)

    def test_route_module_star_import_cannot_revive_imported_namespace(self):
        project = self.project()
        project[2].import_('*', 'unknown_exports', '*')
        self.assert_unregistered(self.bind(project), project)

    def test_mutated_handler_member_invalidates_just_that_export(self):
        project = self.project()
        routes = project[2]
        routes.body.append(routes.stmt('assign', (routes.literal('replacement'),),
                                       (routes.member(routes.name('handlers'), 'read_document'),)))
        linked = self.bind(project)
        self.assertNotIn(linked.resolver.cell(project[3].id, 'incoming'), linked.parameter_roles)
        self.assertEqual(linked.parameter_roles[linked.resolver.cell(project[4].id, 'incoming')][0], 'django.request')

    def test_setattr_handler_replacement_invalidates_export(self):
        project = self.project()
        routes = project[2]
        routes.body.append(routes.stmt('eval', (routes.call(routes.name('setattr'), routes.name('handlers'),
                          routes.literal('read_document'), routes.literal('replacement')),)))
        linked = self.bind(project)
        self.assertNotIn(linked.resolver.cell(project[3].id, 'incoming'), linked.parameter_roles)
        self.assertEqual(linked.parameter_roles[linked.resolver.cell(project[4].id, 'incoming')][0], 'django.request')

    def test_rebound_handler_parameter_does_not_become_http_input(self):
        project = self.project(rebound_parameter=True)
        linked = self.bind(project)
        self.assertNotIn(linked.resolver.cell(project[3].id, 'incoming'), linked.parameter_roles)
        self.assertFalse(any(s['function_id'] == project[3].id for s in linked.sources.values()))

    def test_lexically_shadowed_namespace_parameter_is_not_module_import(self):
        project = self.project(register=False)
        routes = project[2]
        registration = routes.call(routes.name('path'), routes.literal('documents/'),
                                   routes.member(routes.name('handlers'), 'read_document'))
        routes.define('make_routes', ('handlers',), (routes.stmt('return', (registration,)),))
        self.assert_unregistered(self.bind(project), project)

    def test_dynamic_handler_field_does_not_guess_an_export(self):
        project = self.project(register=False)
        routes = project[2]
        callback = routes.x('field', routes.name('handlers'), routes.name('selected_handler'))
        routes.body.append(routes.stmt('eval', (routes.call(routes.name('path'), routes.literal('documents/'), callback),)))
        self.assert_unregistered(self.bind(project), project)

    def test_unrelated_partial_child_keeps_unique_top_level_handler_conditionally(self):
        project = self.project()
        # 文件其他不支持节点不抹掉已纳入的唯一声明；这里只登记原声明体的条件性角色。
        child = replace(project[1].finish('partial'), diagnostics=(
            Diagnostic('expression_unsupported', project[1].origin),))
        linked = bindings(project[0], child, project[2], catalogue=catalogue())
        linked.transform()
        self.assert_registered(linked, project)

    def assert_child_unavailable(self, *, state='partial', reason=None):
        project = self.project()
        child = project[1].finish(state)
        if reason:
            child = replace(child, diagnostics=(Diagnostic(reason, project[1].origin),))
        linked = bindings(project[0], child, project[2], catalogue=catalogue())
        linked.transform()
        self.assert_unregistered(linked, project)

    def test_failed_child_does_not_grant_handler_role(self):
        self.assert_child_unavailable(state='failed')

    def test_not_run_child_does_not_grant_handler_role(self):
        self.assert_child_unavailable(state='not_run')

    def test_parse_failed_diagnostic_blocks_partial_child_handler(self):
        # 原 lower 在 SyntaxError 使用 python_parse_failed；读取该静态字符串而不执行 lower。
        self.assert_child_unavailable(reason='python_parse_failed')

    def test_lowering_resource_diagnostic_blocks_partial_child_handler(self):
        self.assert_child_unavailable(reason='parser_or_lowering_resource')

    def test_conditional_handler_declaration_is_not_unique_top_level_export(self):
        project = self.project()
        handlers = project[1]
        declaration = next(s for s in handlers.body if s.kind == 'function' and s.name == project[3].id)
        handlers.body.remove(declaration)
        handlers.body.append(handlers.stmt('if', (handlers.name('feature_enabled'),), body=(declaration,)))
        linked = self.bind(project)
        self.assertNotIn(linked.resolver.cell(project[3].id, 'incoming'), linked.parameter_roles)
        self.assertFalse(any(s['function_id'] == project[3].id for s in linked.sources.values()))

    def test_duplicate_handler_declaration_is_not_arbitrarily_selected(self):
        project = self.project()
        handlers = project[1]
        duplicate = handlers.define('read_document', ('incoming',), ())
        # 同名覆盖必须是两个有效 Function ID，不能用重复 ID 的无效 Program 冒充负例。
        second_id = duplicate.id + ':second-declaration'
        handlers.functions[-1] = replace(duplicate, id=second_id)
        handlers.body[-1] = replace(handlers.body[-1], name=second_id)
        linked = self.bind(project)
        self.assertNotIn(linked.resolver.cell(project[3].id, 'incoming'), linked.parameter_roles)
        self.assertFalse(any(s['function_id'] == project[3].id for s in linked.sources.values()))

    def test_unknown_decorator_preserves_unknown_and_conditional_original_body(self):
        project = self.project()
        handlers = project[1]
        handlers.functions[:] = [replace(fn, unknowns=('decorator_replacement_unknown',))
                                 if fn.id == project[3].id else fn for fn in handlers.functions]
        linked = self.bind(project)
        cell = linked.resolver.cell(project[3].id, 'incoming')
        self.assertEqual(linked.parameter_roles[cell][0], 'django.request')
        self.assertIn('条件', linked.parameter_roles[cell][1])
        self.assertIn('装饰器', linked.parameter_roles[cell][1])
        self.assertIn('decorator_replacement_unknown', linked.functions[project[3].id].unknowns)
