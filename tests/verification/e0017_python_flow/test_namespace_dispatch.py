"""原创bare-root共存配置IR；只核静态身份，不运行项目、lower或原生。"""
import ast
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.config_inputs import AuxiliaryConfig
from security_engine.rules.python_http import REQUEST
from security_engine.semantics.ir import Function, Parameter, Program
from security_engine.semantics.limits import Budget
from verification.e0016_semantics.test_python_dispatch import OriginalFixture


MATERIALS = Path(__file__).with_name('materials')


class NamespaceFixture(OriginalFixture):
    """在既有原创IR构造器上补模块函数/条件导入/删除；不调用生产解析器。"""
    def statement(self, node):
        u = self.unit
        if isinstance(node, ast.FunctionDef):
            fid = u.module + ':function:' + node.name
            parameters = tuple(Parameter(p.arg, 'positional', self.origin(p)) for p in node.args.args)
            body = tuple(self.statement(statement) for statement in node.body)
            u.functions.append(Function(fid, u.path, node.name, 'python', u.module,
                                        self.origin(node), parameters, body))
            u.origin = self.origin(node)
            return u.stmt('function', targets=(u.name(node.name),), name=fid)
        if isinstance(node, ast.If):
            condition = self.expression(node.test)
            body = tuple(self.statement(child) for child in node.body)
            alternate = tuple(self.statement(child) for child in node.orelse)
            u.origin = self.origin(node)
            return u.stmt('if', (condition,), body=body, alternate=alternate)
        if isinstance(node, ast.Import):
            if len(node.names) != 1:
                raise AssertionError('条件导入fixture只使用单alias')
            alias = node.names[0]
            u.origin = self.origin(node)
            u.import_(alias.asname or alias.name.split('.')[0], alias.name, namespace=True)
            return u.body.pop()
        if isinstance(node, ast.Delete):
            targets = tuple(self.expression(target) for target in node.targets)
            u.origin = self.origin(node)
            return u.stmt('delete', targets=targets)
        return super().statement(node)


def build_namespace(*, dispatcher=None, operations=None, extras=(), with_config=True,
                    names=('LeafPreview', 'SummaryPreview')):
    """所有来源为本目录原创良性材料；XML类集合仅是选择事实，不是可达断言。"""
    operations = operations if operations is not None else (MATERIALS / 'namespace_tasks.py.txt').read_text(encoding='utf-8')
    dispatcher = dispatcher if dispatcher is not None else (MATERIALS / 'namespace_dispatcher.py.txt').read_text(encoding='utf-8')
    builders = [NamespaceFixture('story/tasks.py', operations),
                NamespaceFixture('story/dispatcher.py', dispatcher)]
    builders.extend(NamespaceFixture(path, text) for path, text in extras)
    units, facts = [], {}
    for builder in builders:
        unit, framework = builder.build()
        units.append(unit); facts[unit.path] = framework
    raw = ('<attacks>' + ''.join('<attack><class>' + name + '</class></attack>' for name in names)
           + '</attacks>').encode('utf-8')
    config = AuxiliaryConfig('settings/views.xml', raw, sha256(raw).hexdigest())
    budget, cat = Budget(), catalogue()
    program = Program(tuple(unit.finish() for unit in units))
    bindings = ModelBindings(program, cat, budget, facts, auxiliary_configs=(config,) if with_config else ())
    return SimpleNamespace(bindings=bindings, builders=builders, units=units, config=config)


class BareNamespaceDispatchTests(unittest.TestCase):
    def assert_registry(self, shape, count=1):
        helper = shape.bindings.python_http.dispatch
        self.assertIsNotNone(helper)
        self.assertTrue(helper.converged)
        self.assertEqual(len(helper.registries), count)
        return helper

    def test_bare_root_and_child_imports_build_exact_child_family(self):
        shape = build_namespace()
        helper = self.assert_registry(shape)
        family, _config = next(iter(helper.registries.values()))
        self.assertEqual(set(helper._classes(family)),
                         {shape.builders[0].class_ids['LeafPreview'], shape.builders[0].class_ids['SummaryPreview']})
        # 正常固定资料仍在同一实例族，不因class名被错误标为请求来源。
        summary = shape.builders[0].methods[('SummaryPreview', 'preview')]
        cell = shape.bindings.resolver.cell(summary, 'envelope')
        self.assertIn(cell, shape.bindings.parameter_roles)
        self.assertEqual(shape.bindings.parameter_roles[cell][0], REQUEST)

    def test_repeated_bare_child_import_is_same_declared_namespace(self):
        text = (MATERIALS / 'namespace_dispatcher.py.txt').read_text(encoding='utf-8')
        shape = build_namespace(dispatcher=text.replace('import story.tasks\n', 'import story.tasks\nimport story.tasks\n'))
        self.assert_registry(shape)

    def test_explicit_child_import_not_arbitrary_root_lookup(self):
        text = (MATERIALS / 'namespace_dispatcher.py.txt').read_text(encoding='utf-8')
        shape = build_namespace(dispatcher=text.replace('import story.tasks\n', ''))
        self.assert_registry(shape, 0)

    def test_root_module_package_ambiguity_not_filtered_into_child(self):
        # 完整child导入在成功的普通绝对导入前提下可定位；从不挑选根pkg候选。
        extras = (('story.py', 'pass\n'), ('story/__init__.py', 'pass\n'))
        self.assert_registry(build_namespace(extras=extras))
        text = (MATERIALS / 'namespace_dispatcher.py.txt').read_text(encoding='utf-8')
        root_only = text.replace('import story.tasks\n', '').replace('getattr(story.tasks,', 'getattr(story,')
        self.assert_registry(build_namespace(dispatcher=root_only, extras=extras), 0)

    def test_same_named_exact_child_module_and_package_remain_unknown(self):
        shape = build_namespace(extras=(('story/tasks/__init__.py', 'pass\n'),))
        self.assert_registry(shape, 0)

    def test_assignment_or_delete_of_root_does_not_revive_import_identity(self):
        text = (MATERIALS / 'namespace_dispatcher.py.txt').read_text(encoding='utf-8')
        for mutation in ('story = "fixed"\n', 'del story\n'):
            with self.subTest(mutation=mutation):
                shape = build_namespace(dispatcher=text.replace('class PreviewLedger:', mutation + 'class PreviewLedger:'))
                self.assert_registry(shape, 0)

    def test_explicit_as_even_same_spelling_is_not_bare_root_coexistence(self):
        text = (MATERIALS / 'namespace_dispatcher.py.txt').read_text(encoding='utf-8')
        for statement in ('import story as story\n', 'import other as story\n'):
            with self.subTest(statement=statement):
                shape = build_namespace(dispatcher=text.replace('import story\n', statement))
                self.assert_registry(shape, 0)

    def test_conditional_child_import_does_not_prove_module_initialized(self):
        text = (MATERIALS / 'namespace_dispatcher.py.txt').read_text(encoding='utf-8')
        shape = build_namespace(dispatcher=text.replace('import story.tasks\n', 'if enabled:\n    import story.tasks\n'))
        self.assert_registry(shape, 0)

    def test_root_members_and_explicit_alias_writes_invalidate_registry(self):
        text = (MATERIALS / 'namespace_dispatcher.py.txt').read_text(encoding='utf-8')
        for mutation in ('story.tasks = "fixed"\n', 'story.tasks.LeafPreview = "fixed"\n',
                         'alias = story\nalias.tasks = "fixed"\n',
                         'setattr(story, "tasks", "fixed")\n'):
            with self.subTest(mutation=mutation):
                shape = build_namespace(dispatcher=text.replace('class PreviewLedger:', mutation + 'class PreviewLedger:'))
                self.assert_registry(shape, 0)

    def test_dynamic_module_hook_does_not_prove_selected_classes(self):
        operations = (MATERIALS / 'namespace_tasks.py.txt').read_text(encoding='utf-8')
        shape = build_namespace(operations=operations + 'def __getattr__(name):\n    return None\n')
        self.assert_registry(shape, 0)

    def test_cross_file_full_namespace_and_alias_member_writes_invalidate(self):
        for text in ('import story\nimport story.tasks\nstory.tasks.LeafPreview = "fixed"\n',
                     'import story.tasks as tasks\ntasks.LeafPreview = "fixed"\n'):
            with self.subTest(text=text):
                self.assert_registry(build_namespace(extras=(('observer.py', text),)), 0)

    def test_no_config_and_unknown_selected_class_do_not_create_registry(self):
        self.assertIsNone(build_namespace(with_config=False).bindings.python_http.dispatch)
        self.assert_registry(build_namespace(names=('LeafPreview', 'MissingPreview')), 0)
