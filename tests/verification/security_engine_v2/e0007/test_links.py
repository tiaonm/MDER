"""静态绑定的开发正负例：真实私有IR，不运行目标或Tree-sitter。"""
from dataclasses import replace
import unittest

from security_engine.semantics.bindings import Resolver
from security_engine.semantics.ir import ExportSpec
from security_engine.semantics.limits import Budget
from .support import Unit, program, bindings


class StaticExportTests(unittest.TestCase):
    def test_python_direct_function(self):
        u = Unit("a.py"); f = u.define("clean")
        self.assertEqual(Resolver(program(u), Budget()).exported(u.path, "clean"), (frozenset((f.id,)), True))

    def test_python_alias_export(self):
        u = Unit("a.py"); f = u.define("clean"); u.assign("public", u.name("clean"))
        self.assertEqual(Resolver(program(u), Budget()).exported(u.path, "public")[0], {f.id})

    def test_python_alias_before_definition_not_runtime_binding(self):
        u = Unit('forward.py'); u.assign('public', u.name('clean')); u.define('clean')
        self.assertFalse(Resolver(program(u), Budget()).exported(u.path, 'public')[1])

    def test_javascript_const_alias_before_initialization_unknown(self):
        u = Unit('forward.js', 'javascript'); u.assign('public', u.name('later'))
        f = u.define('body'); u.assign('later', u.x('function', name=f.id)); u.exports.append(ExportSpec('public', 'public'))
        self.assertFalse(Resolver(program(u), Budget()).exported(u.path, 'public')[1])

    def test_javascript_hoisted_function_can_precede_declaration(self):
        u = Unit('hoist.js', 'javascript'); u.assign('public', u.name('clean')); f = u.define('clean')
        u.exports.append(ExportSpec('public', 'public'))
        self.assertEqual(Resolver(program(u), Budget()).exported(u.path, 'public')[0], {f.id})

    def test_other_module_namespace_write_invalidates_export(self):
        a = Unit('library.py'); a.define('clean')
        b = Unit('consumer.py'); b.import_('library', 'library', namespace=True)
        b.body.append(b.stmt('assign', (b.literal('replacement'),), (b.member(b.name('library'), 'clean'),)))
        self.assertFalse(Resolver(program(a, b), Budget()).exported(a.path, 'clean')[1])

    def test_python_reexport_import_alias(self):
        a = Unit("pkg/core.py"); f = a.define("clean")
        b = Unit("pkg/api.py"); b.import_("public", "core", "clean", level=1)
        self.assertEqual(Resolver(program(a, b), Budget()).exported(b.path, "public"), (frozenset((f.id,)), True))

    def test_python_namespace_attribute_alias(self):
        a = Unit("core.py"); f = a.define("clean")
        b = Unit("api.py"); b.import_("mod", "core", namespace=True); b.assign("public", b.member(b.name("mod"), "clean"))
        self.assertEqual(Resolver(program(a, b), Budget()).exported(b.path, "public")[0], {f.id})

    def test_relative_from_dot_module_none_is_not_discarded(self):
        a = Unit("pkg/core.py"); a.define("clean")
        b = Unit("pkg/api.py"); b.import_("core", None, "core", level=1)
        r = Resolver(program(a, b), Budget())
        self.assertIn("pkg/core.py", r.locate(r.units[b.path], b.imports[0]))

    def test_relative_submodule_member_is_real_function(self):
        a = Unit("pkg/core.py"); f = a.define("clean")
        b = Unit("pkg/api.py"); b.import_("core", None, "core", level=1)
        links = bindings(a, b)
        self.assertEqual(links.local_functions(b.member(b.name("core"), "clean"), links.functions[b.module]), (f.id,))

    def test_relative_submodule_member_alias_export(self):
        a = Unit('pkg/core.py'); f = a.define('clean')
        b = Unit('pkg/api.py'); b.import_('core', None, 'core', level=1)
        b.assign('public', b.member(b.name('core'), 'clean'))
        self.assertEqual(Resolver(program(a, b), Budget()).exported(b.path, 'public'), (frozenset((f.id,)), True))

    def test_relative_submodule_mutation_invalidates_function(self):
        a = Unit('pkg/core.py'); a.define('clean')
        b = Unit('pkg/api.py'); b.import_('core', None, 'core', level=1)
        b.body.append(b.stmt('assign', (b.literal('replacement'),), (b.member(b.name('core'), 'clean'),)))
        self.assertFalse(Resolver(program(a, b), Budget()).exported(a.path, 'clean')[1])

    def test_dynamic_namespace_write_blocks_module(self):
        a = Unit('core.py'); a.define('clean')
        b = Unit('api.py'); b.import_('core', 'core', namespace=True)
        b.body.append(b.stmt('assign', (b.literal('replacement'),), (b.x('field', b.name('core'), b.name('key')),)))
        self.assertFalse(Resolver(program(a, b), Budget()).exported(a.path, 'clean')[1])

    def test_child_module_is_not_same_named_function(self):
        a = Unit("pkg/core.py"); a.define("core")
        b = Unit("pkg/api.py"); b.import_("core", None, "core", level=1)
        r = Resolver(program(a, b), Budget()); v = r.import_value(b.module, "core")
        self.assertEqual(v.functions, frozenset()); self.assertEqual(v.points, {"module:pkg/core.py"})

    def test_relative_above_snapshot_root_is_unknown(self):
        a = Unit("outside.py"); a.define("clean")
        b = Unit("pkg/api.py"); b.import_("clean", "outside", "clean", level=3)
        self.assertFalse(Resolver(program(a, b), Budget()).exported(b.path, "clean")[1])

    def test_reassigned_function_export_is_unknown(self):
        u = Unit("a.py"); u.define("clean"); u.assign("clean", u.literal("not a function"))
        self.assertEqual(Resolver(program(u), Budget()).exported(u.path, "clean"), (frozenset(), False))

    def test_conditional_alias_is_unknown(self):
        u = Unit("a.py"); u.define("clean")
        u.body.append(u.stmt("if", body=(u.stmt("assign", (u.name("clean"),), (u.name("public"),)),)))
        self.assertFalse(Resolver(program(u), Budget()).exported(u.path, "public")[1])

    def test_cycle_is_unknown_not_recursion_error(self):
        a = Unit("a.py"); a.import_("public", "b", "public")
        b = Unit("b.py"); b.import_("public", "a", "public")
        self.assertEqual(Resolver(program(a, b), Budget()).exported(a.path, "public"), (frozenset(), False))

    def test_missing_dependency_is_unknown(self):
        u = Unit("a.py"); u.import_("public", "missing", "clean")
        self.assertFalse(Resolver(program(u), Budget()).exported(u.path, "public")[1])

    def test_partial_unit_not_promoted_complete(self):
        u = Unit("a.py"); u.define("clean")
        self.assertFalse(Resolver(program(u.finish("partial")), Budget()).exported(u.path, "clean")[1])

    def test_module_global_write_invalidates_export(self):
        u = Unit("a.py"); u.define("clean")
        f = u.define("mutate", body=(u.stmt("assign", (u.literal("changed"),), (u.name("clean"),)),))
        u.functions[-1] = replace(f, globals=("clean",))
        self.assertFalse(Resolver(program(u), Budget()).exported(u.path, "clean")[1])

    def test_esm_explicit_reexport(self):
        a = Unit("core.js", "javascript"); f = a.define("clean"); a.exports.append(ExportSpec("clean", "clean"))
        b = Unit("api.js", "javascript"); b.exports.append(ExportSpec("public", "clean", "./core.js"))
        self.assertEqual(Resolver(program(a, b), Budget()).exported(b.path, "public"), (frozenset((f.id,)), True))

    def test_esm_reexport_cycle(self):
        a = Unit("a.js", "javascript"); a.exports.append(ExportSpec("x", "x", "./b.js"))
        b = Unit("b.js", "javascript"); b.exports.append(ExportSpec("x", "x", "./a.js"))
        self.assertFalse(Resolver(program(a, b), Budget()).exported(a.path, "x")[1])

    def test_esm_duplicate_export_is_unknown(self):
        u = Unit("a.js", "javascript"); u.define("f"); u.exports.extend((ExportSpec("x", "f"), ExportSpec("x", "f")))
        self.assertFalse(Resolver(program(u), Budget()).exported(u.path, "x")[1])


class CommonJsObjectTests(unittest.TestCase):
    def pair(self, value=None):
        a = Unit("lib.js", "javascript"); f = a.define("transform", ("value",))
        a.write(a.member(a.name("module"), "exports"), value(a, f) if value else a.obj(transform=a.name("transform")))
        b = Unit("app.js", "javascript"); b.assign("lib", b.call(b.name("require"), b.literal("./lib.js")))
        return a, b, f

    def target(self, a, b, name="transform"):
        links = bindings(a, b)
        module = links.functions[b.module]
        return links.local_functions(b.member(b.name("lib"), name), module)

    def test_closed_object_function_export(self):
        a, b, f = self.pair(); self.assertEqual(self.target(a, b), (f.id,))

    def test_object_capture_before_const_initialization_unknown(self):
        a = Unit('lib.js', 'javascript'); f = a.define('body')
        a.write(a.member(a.name('module'), 'exports'), a.obj(transform=a.name('later')))
        a.assign('later', a.x('function', name=f.id))
        b = Unit('app.js', 'javascript'); b.assign('lib', b.call(b.name('require'), b.literal('./lib')))
        self.assertEqual(self.target(a, b), ())

    def test_object_function_declaration_is_hoisted(self):
        a = Unit('lib.js', 'javascript')
        a.write(a.member(a.name('module'), 'exports'), a.obj(transform=a.name('later')))
        f = a.define('later')
        b = Unit('app.js', 'javascript'); b.assign('lib', b.call(b.name('require'), b.literal('./lib')))
        self.assertEqual(self.target(a, b), (f.id,))

    def test_object_ready_const_alias_resolves(self):
        a = Unit('lib.js', 'javascript'); f = a.define('body')
        a.assign('later', a.x('function', name=f.id)); a.assign('alias', a.name('later'))
        a.write(a.member(a.name('module'), 'exports'), a.obj(transform=a.name('alias')))
        b = Unit('app.js', 'javascript'); b.assign('lib', b.call(b.name('require'), b.literal('./lib')))
        self.assertEqual(self.target(a, b), (f.id,))

    def test_alias_does_not_retroactively_capture_later_const(self):
        a = Unit('lib.js', 'javascript'); f = a.define('body')
        a.assign('alias', a.name('later')); a.assign('later', a.x('function', name=f.id))
        a.write(a.member(a.name('module'), 'exports'), a.obj(transform=a.name('alias')))
        b = Unit('app.js', 'javascript'); b.assign('lib', b.call(b.name('require'), b.literal('./lib')))
        self.assertEqual(self.target(a, b), ())

    def test_named_export_before_const_remains_unknown(self):
        a = Unit('lib.js', 'javascript'); f = a.define('body')
        a.write(a.member(a.name('exports'), 'transform'), a.name('later'))
        a.assign('later', a.x('function', name=f.id))
        b = Unit('app.js', 'javascript'); b.assign('lib', b.call(b.name('require'), b.literal('./lib')))
        self.assertEqual(self.target(a, b), ())

    def test_conditional_function_declaration_not_unconditionally_hoisted(self):
        a, b, _ = self.pair()
        declaration = a.body.pop(0)
        a.body.insert(0, a.stmt('if', body=(declaration,)))
        self.assertEqual(self.target(a, b), ())

    def test_short_circuit_alias_not_unconditionally_initialized(self):
        a = Unit('lib.js', 'javascript'); a.define('body')
        conditional = a.x('binary', a.name('enabled'), a.x('assign_expr', a.name('alias'), a.name('body')), name='&&')
        a.body.append(a.stmt('eval', (conditional,)))
        a.write(a.member(a.name('module'), 'exports'), a.obj(transform=a.name('alias')))
        b = Unit('app.js', 'javascript'); b.assign('lib', b.call(b.name('require'), b.literal('./lib')))
        self.assertEqual(self.target(a, b), ())

    def test_export_renamed_key(self):
        a, b, f = self.pair(lambda a, f: a.obj(public=a.name("transform")))
        self.assertEqual(self.target(a, b, "public"), (f.id,))

    def test_missing_key_not_default(self):
        a, b, _ = self.pair(); self.assertEqual(self.target(a, b, "missing"), ())

    def test_plain_string_member_not_function(self):
        a, b, _ = self.pair(lambda a, f: a.obj(transform=a.literal("constant")))
        self.assertEqual(self.target(a, b), ())

    def test_duplicate_keys_rejected(self):
        a, b, _ = self.pair(lambda a, f: a.x("object", a.literal("transform"), a.name("transform"), a.literal("transform"), a.name("transform")))
        self.assertEqual(self.target(a, b), ())

    def test_spread_kept_unknown(self):
        a, b, _ = self.pair(lambda a, f: a.x("object", a.x("spread", a.name("other"))))
        self.assertEqual(self.target(a, b), ())

    def test_computed_key_kept_unknown(self):
        a, b, _ = self.pair(lambda a, f: a.x("object", a.name("key"), a.name("transform")))
        self.assertEqual(self.target(a, b), ())

    def test_prototype_key_kept_unknown(self):
        a, b, _ = self.pair(lambda a, f: a.obj(__proto__=a.name("transform"), transform=a.name("transform")))
        self.assertEqual(self.target(a, b), ())

    def test_mixed_member_write_invalidates_object(self):
        a, b, _ = self.pair(); a.write(a.member(a.member(a.name("module"), "exports"), "other"), a.name("transform"))
        self.assertEqual(self.target(a, b), ())

    def test_second_default_write_is_unknown(self):
        a, b, _ = self.pair(); a.write(a.member(a.name("module"), "exports"), a.obj(transform=a.name("transform")))
        self.assertEqual(self.target(a, b), ())

    def test_exports_escape_to_unknown_call_is_unknown(self):
        a, b, _ = self.pair(); a.body.append(a.stmt("eval", (a.call(a.name("unknown"), a.name("module")),)))
        self.assertEqual(self.target(a, b), ())

    def test_function_reassignment_not_resurrected(self):
        a, b, _ = self.pair(); a.assign("transform", a.literal("no function"))
        self.assertEqual(self.target(a, b), ())

    def test_consumer_member_reassignment_is_unknown(self):
        a, b, _ = self.pair(); b.write(b.member(b.name("lib"), "transform"), b.literal("changed"))
        self.assertEqual(self.target(a, b), ())

    def test_same_basename_different_directories_does_not_mix(self):
        a, b, f = self.pair(); c = Unit("other/lib.js", "javascript"); c.define("transform")
        links = bindings(a, b, c)
        self.assertEqual(links.local_functions(b.member(b.name("lib"), "transform"), links.functions[b.module]), (f.id,))
