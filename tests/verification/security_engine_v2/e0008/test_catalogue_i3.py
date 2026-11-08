"""I3目录字段与语义边界检查；不导入目标项目或宣称原生效果。"""
import unittest

from security_engine.development.catalogue import documents as i2_documents
from security_engine.development.catalogue_i3 import VERSION, catalogue, documents
from security_engine.rules.catalog import Catalogue


class I3CatalogueTests(unittest.TestCase):
    def test_explicit_new_version_keeps_i2_documents_unchanged(self):
        rules, models = documents()
        self.assertEqual(VERSION, 'e-development-mechanisms/0.2.0-rc1')
        self.assertEqual((rules['id'], models['id']), ('e-development-mechanisms',) * 2)
        self.assertEqual((rules['version'], models['version']), ('0.2.0-rc1',) * 2)
        self.assertEqual((i2_documents()[0]['version'], len(i2_documents()[0]['rules'])), ('0.1.0-rc1', 3))
        self.assertEqual(len(i2_documents()[1]['models']), 17)

    def test_four_rules_use_existing_closed_catalogue(self):
        c = catalogue()
        self.assertIsInstance(c, Catalogue)
        self.assertEqual({r['id'] for r in c.rules}, {'native.sql', 'native.ssrf', 'native.command', 'native.path'})
        path = next(r for r in c.rules if r['id'] == 'native.path')
        self.assertEqual((path['cwe'], path['languages']), ('CWE-22', ['python', 'javascript']))

    def test_i3_request_parameter_models_require_explicit_entry_identity(self):
        c=catalogue()
        self.assertEqual(c.resolve('python','django.request.GET')['id'],'e-i3.django-input')
        self.assertEqual(c.resolve('javascript','express.request.query')['id'],'e-i3.express-input')
        self.assertEqual(c.resolve('python','django.urls.path')['role'],'route')

    def test_new_documents_are_not_shared_mutable_state(self):
        a, b = documents(); a['rules'][-1]['languages'].clear(); b['models'][-1]['targets'].clear()
        c, d = documents()
        self.assertEqual(c['rules'][-1]['languages'], ['python', 'javascript'])
        self.assertEqual(d['models'][-1]['targets'], ['express.response.download'])

    def test_only_bound_exact_path_apis_are_sinks(self):
        c = catalogue()
        for language, target in (('python', 'builtin.open'), ('python', 'io.open'),
            ('python', 'pathlib.Path.read_text'), ('python', 'flask.send_file'),
            ('javascript', 'fs.readFile'), ('javascript', 'fs.promises.readFile'),
            ('javascript', 'fs/promises.readFile'), ('javascript', 'express.response.sendFile')):
            with self.subTest(target=target):
                m = c.resolve(language, target)
                self.assertIsNotNone(m)
                self.assertEqual((m['role'], m['rule'], m['match']), ('sink', 'native.path', 'exact'))
        self.assertIsNone(c.resolve('javascript', 'ordinary.readFile'))
        self.assertIsNone(c.resolve('python', 'pathlib.Path.unknown_method'))

    def test_path_constructor_and_bound_method_slots_are_explicit(self):
        c = catalogue(); constructor = c.resolve('python', 'pathlib.Path')
        self.assertEqual((constructor['role'], constructor['returns_class'], constructor['returns_from']),
                         ('constructor', 'pathlib.Path', [0]))
        self.assertEqual(c.resolve('python', 'pathlib.Path.open')['argument'], 0)
        self.assertEqual(c.resolve('python', 'builtin.open')['keywords'], ['file'])

    def test_normalization_and_composition_never_sanitize(self):
        c = catalogue()
        for language, target in (('python', 'pathlib.Path.resolve'), ('python', 'pathlib.Path.joinpath'),
            ('python', 'os.path.realpath'), ('python', 'ntpath.join'),
            ('javascript', 'path.normalize'), ('javascript', 'path.resolve'),
            ('javascript', 'path.win32.join')):
            with self.subTest(target=target):
                m = c.resolve(language, target)
                self.assertEqual((m['role'], m['sanitizes']), ('flow', []))
                self.assertIsNone(m['rule'])

    def test_directory_response_is_not_plain_filename_sink(self):
        c = catalogue(); directory = c.resolve('python', 'flask.send_from_directory')
        direct = c.resolve('python', 'flask.send_file')
        self.assertEqual((directory['id'], directory['argument'], directory['keywords']),
                         ('e-i3.flask-directory-file', 0, ['directory']))
        self.assertNotEqual(directory['id'], direct['id'])
        self.assertEqual(direct['keywords'], ['path_or_file'])

    def test_generic_requests_methods_bind_url_slot_not_method(self):
        c = catalogue()
        for target in ('requests.request', 'requests.Session.request'):
            with self.subTest(target=target):
                m = c.resolve('python', target)
                self.assertEqual((m['argument'], m['keywords'], m['rule']), (1, ['url'], 'native.ssrf'))
        self.assertEqual(c.resolve('python', 'requests.Session.get')['argument'], 0)
        self.assertEqual(c.resolve('python', 'requests.Session')['returns_class'], 'requests.Session')

    def test_real_framework_source_models_have_explicit_identities(self):
        c = catalogue()
        for language, target in (('python', 'flask.request.values.get'), ('python', 'flask.request.get_json'),
            ('python', 'django.request.headers.get'), ('javascript', 'express.request.headers.accept'),
            ('javascript', 'express.request.get'), ('javascript', 'express.request.header')):
            with self.subTest(target=target):
                self.assertEqual(c.resolve(language, target)['role'], 'source')
        self.assertIsNone(c.resolve('python', 'unbound_request.get_json'))

    def test_sql_convenience_receivers_reuse_query_text_not_new_scanner(self):
        c = catalogue()
        for language, target in (('python', 'sqlite3.connection.execute'), ('javascript', 'pg.Client.query')):
            with self.subTest(target=target):
                m = c.resolve(language, target)
                self.assertEqual((m['rule'], m['condition']), ('native.sql', 'query_text'))
        self.assertEqual(c.resolve('javascript', 'pg.Client')['returns_class'], 'pg.Client')

    def test_i3_adds_no_public_descriptor_fields_or_dynamic_operator(self):
        rules, models = documents()
        expected = set(i2_documents()[1]['models'][0])
        for model in models['models']:
            self.assertEqual(set(model), expected)
        models['models'][-1]['condition'] = 'run_generated_code'
        with self.assertRaises(ValueError): Catalogue.parse(rules, models)
