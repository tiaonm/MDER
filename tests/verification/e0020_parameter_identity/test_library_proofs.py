"""受限库静态身份的原创形状回归，不执行资料或stdlib协议。"""
import unittest

from security_engine.rules.library_bindings import LibraryBindings
from security_engine.rules.python_slots import SlotBindings
from verification.e0020_parameter_identity.test_real_prefixes import shape, evaluate


class LibraryStaticProofChecks(unittest.TestCase):
    def test_unique_plain_initializer_cookie_jar_produces_exact_field_and_item_plans(self):
        data = shape(mechanism='password')
        bindings, fn = data.bindings, data.function
        helper = LibraryBindings(bindings, SlotBindings(bindings))
        fields = [value for statement in bindings.statements(fn.body)
                  for value in bindings.python_http._expressions(statement)
                  if value.kind == 'field' and value.name == 'cookie']
        self.assertTrue(fields)
        field = fields[0]
        classes = bindings.python_http.dispatch.request_classes(field.args[0], fn)
        details = [(cid, [(value.kind, len(value.args), bindings.qualify(value.args[0], bindings.functions[fid])
                         if value.args else None, bindings.functions[fid].name)
                         for value, fid, _ in bindings.python_http.field_writes.get((cid, 'cookie'), ())])
                   for cid in classes]
        detail = {'rows': details, 'library_intact': helper.intact_library('http.cookies.SimpleCookie'),
                  'field_intact': bindings.python_http.request_field_intact(field.args[0], 'cookie', field, fn)}
        self.assertEqual(helper.cookie_role(field, fn), 'http.cookies.SimpleCookie', repr(detail))
        plan = helper.plan(field, fn)
        self.assertIsNotNone(plan, repr(details))
        self.assertEqual(plan.kind, 'rule_plain_slot')

    def test_cookie_value_type_closure_keeps_located_content_provenance_gap(self):
        data = shape(mechanism='password')
        rows, _engine, _gaps = evaluate(data)
        self.assertTrue(rows)  # 参数来源候选正常，不用该gap抹掉已证独立链。
        located = [(origin, fid, site) for origin, fid, site, reason in data.bindings.usage_gaps
                   if reason == 'cookie_content_provenance_unresolved']
        self.assertTrue(located)
        self.assertTrue(any(origin.path == 'folio/entries.py' and fid == data.function.id
                            and type(origin.point('start_byte')) is int for origin, fid, site in located))


if __name__ == '__main__':
    unittest.main()
