"""原创完整IR的登记表身份边界；只验证静态gate，不宣称运行可达或目标效果。"""
from hashlib import sha256
from pathlib import Path
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.config_inputs import AuxiliaryConfig
from security_engine.semantics.ir import Program
from security_engine.semantics.limits import Budget
from verification.e0017_python_flow.test_namespace_dispatch import NamespaceFixture


MATERIALS = Path(__file__).with_name('materials')


def registry_case(*, driver=None, module_path='notebook/entries.py', extra=()):
    """普通导入、精确module路径、XML和构造类均走准确候选的真实私有绑定器。

    材料全部原创；手工IR仅表达该固定资料的AST结构，不调用生产lower，
    不利用目标正文或独立评价资料，不据此宣称实际运行到任何目录项。
    """
    driver = driver if driver is not None else (MATERIALS / 'registry_driver.py.txt').read_text(encoding='utf-8')
    workers = (MATERIALS / 'registry_workers.py.txt').read_text(encoding='utf-8')
    fixtures = [NamespaceFixture(module_path, workers), NamespaceFixture('notebook/reader.py', driver)]
    fixtures.extend(NamespaceFixture(path, text) for path, text in extra)
    units, facts = [], {}
    for fixture in fixtures:
        unit, framework = fixture.build()
        units.append(unit); facts[unit.path] = framework
    raw = b'<attacks><attack><class>PrintedEntry</class></attack><attack><class>DigitalEntry</class></attack></attacks>'
    config = AuxiliaryConfig('settings/reading.xml', raw, sha256(raw).hexdigest())
    program, budget, cat = Program(tuple(unit.finish() for unit in units)), Budget(), catalogue()
    bindings = ModelBindings(program, cat, budget, facts, auxiliary_configs=(config,))
    return SimpleNamespace(bindings=bindings, fixtures=fixtures, units=units, config=config)


def with_method(body):
    """负例在独立普通方法中表达；不因未建全局reach便把潜在写/逃逸当作安全。"""
    driver = (MATERIALS / 'registry_driver.py.txt').read_text(encoding='utf-8')
    return driver + '\n    def inspect(current):\n' + ''.join('        ' + line + '\n' for line in body.splitlines())


class RegistryIdentityAuthorChecks(unittest.TestCase):
    def assert_registry(self, shape, expected):
        helper = shape.bindings.python_http.dispatch
        self.assertIsNotNone(helper)
        self.assertTrue(helper.converged)
        self.assertEqual(len(helper.registries), expected)
        return helper

    def assert_rejected(self, driver):
        # 负例先消除module/registry同名碰撞，避免被前一个必拒门掩盖真正边界。
        driver = driver.replace('notebook.entries', 'notebook.catalogue')
        self.assert_registry(registry_case(driver=driver, module_path='notebook/catalogue.py'), 0)

    def test_proven_module_member_same_spelling_is_not_registry_alias_escape(self):
        # notebook.entries是已明确导入、唯一定位的模块；不是ReadingList.entries。
        shape = registry_case()
        helper = self.assert_registry(shape, 1)
        family, selected = next(iter(helper.registries.values()))
        self.assertEqual(set(helper._classes(family)),
                         {shape.fixtures[0].class_ids[name] for name in ('PrintedEntry', 'DigitalEntry')})
        self.assertEqual(selected.sha256, shape.config.sha256)

    def test_differently_named_module_is_normal_control(self):
        driver = (MATERIALS / 'registry_driver.py.txt').read_text(encoding='utf-8')
        driver = driver.replace('notebook.entries', 'notebook.catalogue')
        self.assert_registry(registry_case(driver=driver, module_path='notebook/catalogue.py'), 1)

    def test_explicit_module_alias_same_named_attribute_remains_module_identity(self):
        driver = (MATERIALS / 'registry_driver.py.txt').read_text(encoding='utf-8')
        driver = driver.replace('import notebook.entries\n', 'import notebook.entries as specifications\n')
        driver = driver.replace('getattr(notebook.entries,', 'getattr(specifications,')
        self.assert_registry(registry_case(driver=driver), 1)

    def test_actual_receiver_field_escape_is_rejected(self):
        for owner in ('current', 'self', 'cls'):
            with self.subTest(owner=owner):
                driver = with_method('observe(current.entries)').replace('def inspect(current):', 'def inspect(' + owner + '):')
                driver = driver.replace('observe(current.entries)', 'observe(' + owner + '.entries)')
                self.assert_rejected(driver)

    def test_unknown_owner_with_same_field_is_not_proven_module_reference(self):
        self.assert_rejected(with_method('observe(ordinary.entries)'))

    def test_registry_list_alias_and_receiver_alias_escape_remain_rejected(self):
        for body in ('alias = current.entries\nobserve(alias)',
                     'alias = current\nobserve(alias.entries)',
                     'alias = current\nalias.entries[0] = "printed"'):
            with self.subTest(body=body):
                self.assert_rejected(with_method(body))

    def test_registry_name_rebind_is_not_namespace_coexistence(self):
        driver = (MATERIALS / 'registry_driver.py.txt').read_text(encoding='utf-8')
        driver = driver.replace('    def previews(current):', '    entries = "printed"\n\n    def previews(current):')
        self.assert_rejected(driver)

    def test_module_root_rebind_does_not_grant_namespace_exemption(self):
        driver = (MATERIALS / 'registry_driver.py.txt').read_text(encoding='utf-8')
        driver = driver.replace('class ReadingList:', 'notebook = "printed"\n\nclass ReadingList:')
        self.assert_rejected(driver)

    def test_registry_item_write_is_rejected(self):
        self.assert_rejected(with_method('current.entries[0] = "printed"'))

    def test_registry_item_argument_escape_is_rejected(self):
        self.assert_rejected(with_method('observe(current.entries[0])'))

    def test_registry_keyword_or_expansion_argument_escape_is_rejected(self):
        for call in ('observe(selection=current.entries)', 'observe(**current.entries)'):
            with self.subTest(call=call):
                self.assert_rejected(with_method(call))

    def test_setattr_and_delattr_of_registry_remain_rejected(self):
        for call in ('setattr(current, "entries", "printed")', 'delattr(current, "entries")'):
            with self.subTest(call=call):
                self.assert_rejected(with_method(call))

    def test_shadowed_registry_name_does_not_supply_module_proof(self):
        driver = with_method('return entries').replace('def inspect(current):', 'def inspect(current, entries):')
        self.assert_rejected(driver)

    def test_registry_list_or_item_return_is_rejected(self):
        for expression in ('current.entries', 'current.entries[0]'):
            with self.subTest(expression=expression):
                self.assert_rejected(with_method('return ' + expression))

    def test_registry_list_or_item_delete_is_rejected(self):
        for expression in ('current.entries', 'current.entries[0]'):
            with self.subTest(expression=expression):
                self.assert_rejected(with_method('del ' + expression))

    def test_known_module_member_write_still_invalidates_namespace(self):
        driver = (MATERIALS / 'registry_driver.py.txt').read_text(encoding='utf-8')
        driver = driver.replace('class ReadingList:', 'notebook.entries = "printed"\n\nclass ReadingList:')
        self.assert_rejected(driver)

    def test_unknown_module_same_member_spelling_cannot_create_registry(self):
        driver = (MATERIALS / 'registry_driver.py.txt').read_text(encoding='utf-8')
        driver = driver.replace('getattr(notebook.entries,', 'getattr(unprovided.entries,')
        self.assert_rejected(driver)
