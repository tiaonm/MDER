"""开发目录、调用槽位与规划接线；不是原生候选效果或独立泛化成绩。"""
from copy import deepcopy
import unittest

from security_engine.development.catalogue import documents, catalogue
from security_engine.rules.catalog import Catalogue
from security_engine.rules.arguments import primary_argument, flow_arguments
from security_engine.semantics.calls import CallRequest
from security_engine.semantics.domain import State, Value
from security_engine.project.build import index
from .support import Unit, bindings


class ModelArgumentTests(unittest.TestCase):
    def request(self, labels):
        u = Unit('args.py')
        return CallRequest('caller', (), 'site', u.origin, Value(),
                           tuple(Value.literal('str', str(i)) for i in range(len(labels))),
                           tuple(labels), State(), tuple('proof'+str(i) for i in range(len(labels))))

    def model(self): return {'argument': 0, 'keywords': ['string'], 'returns_from': [0]}

    def test_keyword_flow_uses_correct_physical_slot(self):
        r = self.request(('encoding', 'string'))
        self.assertEqual(flow_arguments(r, self.model()), (1,))

    def test_irrelevant_keyword_not_used_as_source(self):
        self.assertIsNone(primary_argument(self.request(('encoding',)), self.model()))

    def test_positional_flow(self):
        self.assertEqual(flow_arguments(self.request(('',)), self.model()), (0,))

    def test_duplicate_named_arguments_unknown(self):
        self.assertIsNone(flow_arguments(self.request(('string', 'string')), self.model()))

    def test_positional_named_collision_unknown(self):
        self.assertIsNone(primary_argument(self.request(('', 'string')), self.model()))

    def test_keyword_expansion_unknown(self):
        self.assertIsNone(flow_arguments(self.request(('string', '**')), self.model()))

    def test_alias_keywords_both_present_unknown(self):
        m = self.model(); m['keywords'].append('text')
        self.assertIsNone(primary_argument(self.request(('text', 'string')), m))

    def test_multiple_flow_slots_keep_original_argument_indices(self):
        m = self.model(); m['returns_from'] = [0, 1]
        self.assertEqual(flow_arguments(self.request(('', '')), m), (0, 1))

    def test_no_return_slots_is_empty_not_all_arguments(self):
        m = self.model(); m['returns_from'] = []
        self.assertEqual(flow_arguments(self.request(('',)), m), ())

    def test_nonprimary_flow_slot_cannot_ignore_duplicate_keywords(self):
        m = self.model(); m['returns_from'] = [1]
        self.assertIsNone(flow_arguments(self.request(('', '', 'encoding', 'encoding')), m))

    def test_sql_constructor_member_binding_uses_instance_identity(self):
        u = Unit('database.py'); u.import_('sqlite3', 'sqlite3', namespace=True)
        u.assign('connection', u.call(u.member(u.name('sqlite3'), 'connect'), u.literal(':memory:')))
        u.assign('cursor', u.call(u.member(u.name('connection'), 'cursor')))
        execute = u.call(u.member(u.name('cursor'), 'execute'), u.literal('SELECT 1'))
        u.body.append(u.stmt('eval', (execute,)))
        b = bindings(u, catalogue=catalogue()); b.transform()
        self.assertTrue(any(row['model']['rule'] == 'native.sql' for row in b.calls.values()))

    def test_rebound_connection_does_not_keep_sql_receiver_model(self):
        u = Unit('database.py'); u.import_('sqlite3', 'sqlite3', namespace=True)
        u.assign('cursor', u.call(u.member(u.call(u.member(u.name('sqlite3'), 'connect'), u.literal(':memory:')), 'cursor')))
        u.assign('cursor', u.literal('ordinary'))
        u.body.append(u.stmt('eval', (u.call(u.member(u.name('cursor'), 'execute'), u.literal('SELECT 1')),)))
        b = bindings(u, catalogue=catalogue()); b.transform()
        self.assertFalse(any(row['model']['rule'] == 'native.sql' for row in b.calls.values()))


class DevelopmentCatalogueTests(unittest.TestCase):
    def test_uses_existing_closed_catalogue(self):
        self.assertIsInstance(catalogue(), Catalogue)
        self.assertEqual({r['id'] for r in catalogue().rules}, {'native.sql', 'native.ssrf', 'native.command'})

    def test_documents_do_not_share_mutable_state(self):
        a, b = documents(); b['models'][0]['targets'].append('not.a.framework')
        self.assertNotIn('not.a.framework', documents()[1]['models'][0]['targets'])

    def test_both_languages_have_development_models(self):
        self.assertEqual({m['language'] for m in catalogue().models}, {'python', 'javascript'})

    def test_decode_is_not_a_sanitizer(self):
        m = catalogue().resolve('python', 'urllib.parse.unquote')
        self.assertEqual((m['role'], m['sanitizes']), ('flow', []))

    def test_sqlite_does_not_borrow_other_drivers_keyword_signature(self):
        self.assertEqual(catalogue().resolve('python', 'sqlite3.cursor.execute')['keywords'], [])

    def test_unknown_catalogue_operator_not_accepted(self):
        a, b = documents(); b['models'][0]['condition'] = 'execute_generated_python'
        with self.assertRaises(ValueError): Catalogue.parse(a, b)

    def fixture(self, target='requests', sink='get'):
        u = Unit('generic.py'); u.import_('django', 'django.http', namespace=True); u.import_(target, target, namespace=True)
        source = u.call(u.member(u.member(u.name('ctx'), 'GET'), 'get'), u.literal('input'))
        call = u.call(u.member(u.name(target), sink), source)
        helper = u.define('wrapper', ('ctx',), (u.stmt('return', (call,)),))
        entry = u.call(u.name('wrapper'), u.name('request'))
        u.define('entry', ('request',), (u.stmt('return', (entry,)),))
        b = bindings(u, catalogue=catalogue()); b.transform()
        return u, b, helper

    def test_wrapper_source_and_outbound_model_both_bound(self):
        u, b, helper = self.fixture()
        self.assertTrue(b.sources)
        self.assertTrue(any(row['model']['rule'] == 'native.ssrf' for row in b.calls.values()))
        self.assertTrue(any('包装器参数能力' in c for row in b.sources.values() for c in row['conditions']))

    def test_wrapper_command_model_not_unrelated_family(self):
        _, b, _ = self.fixture('subprocess', 'run')
        self.assertTrue(any(row['model']['rule'] == 'native.command' for row in b.calls.values()))
        self.assertFalse(any(row['model']['rule'] == 'native.sql' for row in b.calls.values()))

    def test_project_planning_uses_new_bound_interface_before_findings(self):
        u, b, _ = self.fixture()
        class Job:
            selected_rules = ('native.sql', 'native.ssrf', 'native.command')
        row = {'path': u.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256}
        facts = index(b, [{**row, 'language': 'python', 'state': 'complete', 'reasons': []}], Job(), [row])
        outgoing = next(p for p in facts['plans'] if p['family'] == 'outbound')
        self.assertEqual(outgoing['execution'], 'scheduled_native')
        self.assertTrue(outgoing['api_calls'])

    def test_binding_gap_has_affected_function_and_origin(self):
        u, b, helper = self.fixture()
        u.body.append(u.stmt('eval', (u.call(u.name('wrapper'), u.literal('normal')),)))
        b = bindings(u, catalogue=catalogue()); b.transform()
        class Job: selected_rules = ('native.ssrf',)
        row = {'path': u.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256}
        facts = index(b, [{**row, 'language': 'python', 'state': 'complete', 'reasons': []}], Job(), [row])
        self.assertTrue(any(g['function_id'] == helper.id and 'framework_parameter_conflicting_or_unknown' in g['reason'] for g in facts['gaps']))
