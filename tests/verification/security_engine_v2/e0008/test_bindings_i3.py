"""真实私有IR绑定的I3正反例；不执行材料中的文件/网络API。"""
from dataclasses import replace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import expressions
from security_engine.rules.path_effects import receiver_argument
from ..e0007.support import Unit, bindings


class I3BindingTests(unittest.TestCase):
    def transform(self, *units):
        b = bindings(*units, catalogue=catalogue()); transformed = b.transform()
        return b, transformed

    def test_open_keyword_file_and_flask_global_request_alias_bound(self):
        u = Unit('views.py'); u.import_('incoming', 'flask', 'request')
        source = u.member(u.name('incoming'), 'values')
        call = u.call(u.name('open'), source, labels=('file',))
        u.define('handler', (), (u.stmt('return', (call,)),))
        b, _ = self.transform(u)
        self.assertTrue(b.sources); self.assertEqual(b.calls[call.id]['model']['rule'], 'native.path')

    def test_pathlib_instance_receiver_is_injected_not_write_content(self):
        u = Unit('files.py'); u.import_('Path', 'pathlib', 'Path')
        u.assign('p', u.call(u.name('Path'), u.literal('/srv/files/readme.txt')))
        call = u.call(u.member(u.name('p'), 'write_text'), u.literal('benign content'), labels=('data',))
        u.body.append(u.stmt('eval', (call,)))
        b, p = self.transform(u)
        transformed = next(x for f in p.functions for s in f.body for x in expressions(s) if x.id == call.id)
        self.assertEqual((transformed.args[1].kind, transformed.args[1].name), ('name', 'p'))
        self.assertEqual(transformed.labels, ('', 'data'))
        self.assertEqual(b.calls[call.id]['target'], 'pathlib.Path.write_text')

    def test_pathlib_zero_argument_read_carries_receiver(self):
        u = Unit('files.py'); u.import_('Path', 'pathlib', 'Path')
        call = u.call(u.member(u.call(u.name('Path'), u.literal('/srv/readme.txt')), 'read_text'))
        u.body.append(u.stmt('eval', (call,)))
        b, p = self.transform(u)
        transformed = next(x for f in p.functions for s in f.body for x in expressions(s) if x.id == call.id)
        self.assertEqual(len(transformed.args), 2); self.assertEqual(transformed.labels, ('',))
        self.assertEqual(b.calls[call.id]['model']['rule'], 'native.path')

    def test_rebound_open_not_builtin_file_model(self):
        u = Unit('normal.py'); u.assign('open', u.literal('local binding'))
        call = u.call(u.name('open'), u.literal('/srv/readme.txt')); u.body.append(u.stmt('eval', (call,)))
        b, _ = self.transform(u); self.assertNotIn(call.id, b.calls)

    def test_path_division_then_file_method_retains_bound_identity(self):
        u=Unit('path_division.py'); u.import_('Path','pathlib','Path')
        path=u.x('binary',u.call(u.name('Path'),u.literal('/srv/files')),u.literal('readme.txt'),name='Div')
        call=u.call(u.member(path,'read_text')); u.body.append(u.stmt('eval',(call,)))
        b,_=self.transform(u); self.assertEqual(b.calls[call.id]['target'],'pathlib.Path.read_text')

    def test_rebound_path_instance_not_method_model(self):
        u = Unit('normal.py'); u.import_('Path', 'pathlib', 'Path')
        u.assign('p', u.call(u.name('Path'), u.literal('/srv/a'))); u.assign('p', u.literal('ordinary'))
        call = u.call(u.member(u.name('p'), 'read_text')); u.body.append(u.stmt('eval', (call,)))
        b, _ = self.transform(u); self.assertNotIn(call.id, b.calls)

    def test_python_namespace_member_replaced_before_use_unknown(self):
        u = Unit('normal.py'); u.import_('requests', 'requests', namespace=True)
        u.body.append(u.stmt('assign', (u.literal('replacement'),), (u.member(u.name('requests'), 'get'),)))
        call = u.call(u.member(u.name('requests'), 'get'), u.literal('https://example.invalid'))
        u.body.append(u.stmt('eval', (call,)))
        b, _ = self.transform(u); self.assertNotIn(call.id, b.calls); self.assertTrue(b.ambiguities)

    def test_python_setattr_through_alias_invalidates_path_member(self):
        u = Unit('normal.py'); u.import_('pathlib', 'pathlib', namespace=True); u.assign('alias', u.name('pathlib'))
        u.body.append(u.stmt('eval', (u.call(u.name('setattr'), u.name('alias'), u.literal('Path'), u.literal('replacement')),)))
        call = u.call(u.member(u.name('pathlib'), 'Path'), u.literal('/srv/a')); u.body.append(u.stmt('eval', (call,)))
        b, _ = self.transform(u); self.assertNotIn(call.id, b.calls)

    def test_builtins_namespace_write_invalidates_implicit_open(self):
        u=Unit('builtin_mutation.py');u.import_('builtins','builtins',namespace=True)
        u.body.append(u.stmt('assign',(u.literal('replacement'),),(u.member(u.name('builtins'),'open'),)))
        call=u.call(u.name('open'),u.literal('/srv/files/readme.txt'));u.body.append(u.stmt('eval',(call,)))
        b,_=self.transform(u);self.assertNotIn(call.id,b.calls)

    def test_builtins_setattr_invalidates_implicit_open(self):
        u=Unit('builtin_mutation.py');u.import_('builtins','builtins',namespace=True)
        u.body.append(u.stmt('eval',(u.call(u.name('setattr'),u.name('builtins'),u.literal('open'),u.literal('replacement')),)))
        call=u.call(u.name('open'),u.literal('/srv/files/readme.txt'));u.body.append(u.stmt('eval',(call,)))
        b,_=self.transform(u);self.assertNotIn(call.id,b.calls)

    def test_flask_json_only_call_is_source_not_method_reference(self):
        u = Unit('json.py'); u.import_('request', 'flask', 'request')
        u.assign('method', u.member(u.name('request'), 'get_json'))
        b, _ = self.transform(u); self.assertFalse(b.sources)
        u.body.append(u.stmt('eval', (u.call(u.member(u.name('request'), 'get_json')),)))
        b, _ = self.transform(u); self.assertEqual(len(b.sources), 1)

    def test_flask_json_result_nested_getter_is_bound_source(self):
        u=Unit('nested_json.py');u.import_('request','flask','request')
        value=u.call(u.member(u.call(u.member(u.name('request'),'get_json')),'get'),u.literal('name'))
        u.body.append(u.stmt('eval',(u.call(u.name('open'),value),)))
        b,_=self.transform(u);self.assertTrue(any(s['target']=='flask.request.json.get'for s in b.sources.values()))

    def test_wrapper_json_parameter_role_comes_from_actual_source_return_model(self):
        u=Unit('wrapped_json.py');u.import_('request','flask','request')
        use=u.call(u.name('open'),u.call(u.member(u.name('data'),'get'),u.literal('name')))
        helper=u.define('load',('data',),(u.stmt('return',(use,)),))
        u.body.append(u.stmt('eval',(u.call(u.name('load'),u.call(u.member(u.name('request'),'get_json'))),)))
        b,_=self.transform(u);self.assertEqual(b.parameter_roles[b.resolver.cell(helper.id,'data')][0],'flask.request.json')

    def test_ordinary_get_json_spelling_is_not_request_model(self):
        u=Unit('ordinary_json.py');u.assign('ordinary',u.obj())
        use=u.call(u.member(u.name('ordinary'),'get_json'));u.body.append(u.stmt('eval',(use,)))
        b,_=self.transform(u);self.assertFalse(b.sources)

    def test_header_container_wrapper_has_explicit_actual_role(self):
        u=Unit('wrapped_headers.py');u.import_('request','flask','request')
        use=u.call(u.name('open'),u.call(u.member(u.name('headers'),'get'),u.literal('name')))
        f=u.define('load',('headers',),(u.stmt('return',(use,)),))
        u.body.append(u.stmt('eval',(u.call(u.name('load'),u.member(u.name('request'),'headers')),)))
        b,_=self.transform(u);self.assertEqual(b.parameter_roles[b.resolver.cell(f.id,'headers')][0],'flask.request.headers')

    def test_requests_request_has_url_slot_one(self):
        u = Unit('url.py'); u.import_('request', 'requests', 'request')
        call = u.call(u.name('request'), u.literal('GET'), u.literal('https://example.invalid'))
        u.body.append(u.stmt('eval', (call,)))
        b, _ = self.transform(u); self.assertEqual(b.calls[call.id]['model']['argument'], 1)

    def test_cross_file_python_wrapper_capability_source_and_path_sink(self):
        a = Unit('pkg/files.py'); call = a.call(a.name('open'), a.call(a.member(a.member(a.name('ctx'), 'GET'), 'get'), a.literal('name')))
        helper = a.define('load', ('ctx',), (a.stmt('return', (call,)),))
        b = Unit('pkg/views.py'); b.import_('django', 'django.http', namespace=True); b.import_('load', 'files', 'load', level=1)
        b.define('entry', ('request',), (b.stmt('return', (b.call(b.name('load'), b.name('request')),)),))
        b.import_('path','django.urls','path')
        b.body.append(b.stmt('eval',(b.call(b.name('path'),b.literal('files/'),b.name('entry')),)))
        link, _ = self.transform(a, b)
        self.assertTrue(any(s['function_id'] == helper.id for s in link.sources.values()))
        self.assertEqual(link.calls[call.id]['model']['rule'], 'native.path')

    def js_route(self, mutate=False):
        u = Unit('app.js', 'javascript'); u.assign('express', u.call(u.name('require'), u.literal('express')))
        u.assign('app', u.call(u.name('express'))); u.assign('fs', u.call(u.name('require'), u.literal('node:fs')))
        use = u.call(u.member(u.name('fs'), 'readFileSync'), u.member(u.member(u.name('incoming'), 'query'), 'name'))
        handler = u.define('entry', ('incoming', 'outgoing'), (u.stmt('return', (use,)),))
        if mutate: u.write(u.member(u.name('app'), 'get'), u.literal('replacement'))
        u.body.append(u.stmt('eval', (u.call(u.member(u.name('app'), 'get'), u.literal('/readme'), u.name('entry')),)))
        return u, handler

    def test_actual_express_route_roles_do_not_need_req_parameter_spelling(self):
        u, f = self.js_route(); b, _ = self.transform(u)
        self.assertEqual(b.parameter_roles[b.resolver.cell(f.id, 'incoming')][0], 'express.request')
        self.assertTrue(b.sources)

    def test_replaced_express_route_cannot_grant_parameter_identity(self):
        u, f = self.js_route(True); b, _ = self.transform(u)
        self.assertNotIn(b.resolver.cell(f.id, 'incoming'), b.parameter_roles); self.assertFalse(b.sources)

    def test_commonjs_wrapper_carries_actual_response_role_across_files(self):
        a = Unit('file.js', 'javascript')
        call = a.call(a.member(a.name('output'), 'sendFile'), a.member(a.member(a.name('input'), 'query'), 'name'))
        fn = a.define('serve', ('input', 'output'), (a.stmt('return', (call,)),))
        a.write(a.member(a.name('module'), 'exports'), a.obj(serve=a.name('serve')))
        b, _ = self.js_route(); b.assign('library', b.call(b.name('require'), b.literal('./file')))
        b.define('controller', ('req', 'res'), (b.stmt('return', (b.call(b.member(b.name('library'), 'serve'), b.name('req'), b.name('res')),)),))
        # 通过实际路由登记controller；仅熟悉的参数名字不是这个用例的身份依据。
        b.body.append(b.stmt('eval', (b.call(b.member(b.name('app'), 'get'), b.literal('/files'), b.name('controller')),)))
        link, _ = self.transform(a, b)
        self.assertEqual(link.calls[call.id]['target'], 'express.response.sendFile')
        self.assertTrue(any(s['function_id']==fn.id for s in link.sources.values()))

    def test_non_path_receiver_is_not_injected(self):
        self.assertFalse(receiver_argument('express.response.sendFile', {'role':'sink'}))

    def test_usage_gap_does_not_reference_truncated_or_missing_map_call(self):
        from security_engine.project.build import index, usage_gaps
        u=Unit('map.py');b,_=self.transform(u)
        inventory=[{'path':u.path,'bytes':len(u.source.raw),'sha256':u.source.sha256}]
        class Job:selected_rules=('native.path',)
        facts=index(b,[{**inventory[0],'language':'python','state':'complete','reasons':[]}],Job(),inventory)
        b.usage_gaps.append((u.origin,u.module,'outside-map-call','usage_argument_shape_unknown'))
        usage_gaps(facts);row=next(g for g in facts['gaps']if 'call_not_in_map' in g['reason'])
        self.assertIsNone(row['call_id']);self.assertEqual(row['function_id'],u.module)
        self.assertIsNone(row['span'])

    def test_framework_import_and_familiar_parameter_name_are_not_entry_proof(self):
        u=Unit('ordinary.py');u.import_('django','django.http',namespace=True)
        use=u.call(u.name('open'),u.call(u.member(u.member(u.name('request'),'GET'),'get'),u.literal('name')))
        u.define('ordinary',('request',),(u.stmt('return',(use,)),))
        b,_=self.transform(u);self.assertFalse(b.sources)
        self.assertTrue(any(g.reason=='framework_parameter_identity_unproven'for g in b.capability_links.gaps))

    def test_express_import_does_not_taint_unregistered_plain_function(self):
        u=Unit('ordinary.js','javascript');u.import_('express','express','default')
        use=u.member(u.member(u.name('req'),'query'),'name');u.define('ordinary',('req','res'),(u.stmt('return',(use,)),))
        b,_=self.transform(u);self.assertFalse(b.sources)
        self.assertTrue(any(g.reason=='framework_parameter_identity_unproven'for g in b.capability_links.gaps))
