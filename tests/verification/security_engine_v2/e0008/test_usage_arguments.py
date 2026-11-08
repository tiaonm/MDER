"""API使用槽的原创良性正负例；不执行源码、网络请求或文件API。"""
from dataclasses import replace
import unittest

from security_engine.rules.usage_arguments import select_usage
from security_engine.semantics.calls import CallRequest
from security_engine.semantics.domain import Value, HeapObject, State
from security_engine.semantics.ir import Origin
from security_engine.semantics.limits import Bounds


class UsageArgumentTests(unittest.TestCase):
    def test_plain_object_is_not_implicitly_url_or_pathlike(self):
        obj,state=self.object({'url':self.source(),'filename':self.source()})
        for target,rule in (('builtin.open','native.path'),('builtin.fetch','native.ssrf')):
            row=self.pick((obj,),target=target,state=state,model={'argument':0,'keywords':[],'condition':'always','rule':rule})
            self.assertIsNone(row.value);self.assertIn('usage_path_or_url_object_not_supported',row.gaps)

    def test_flask_lexical_root_does_not_prove_filesystem_policy(self):
        row=self.pick((self.literal('/srv/static'),self.source()),target='flask.send_from_directory')
        self.assertTrue(row.suppressed);self.assertIn('file_response_filesystem_policy_not_verified',row.gaps)

    def setUp(self):
        self.bounds = Bounds()
        self.path_model = {'argument': 0, 'keywords': ['file'], 'condition': 'always'}
        self.url_model = {'argument': 0, 'keywords': ['url'], 'condition': 'always'}
        self.query_model = {'argument': 0, 'keywords': [], 'condition': 'query_text'}

    def literal(self, value):
        return Value.literal('str', value)

    def source(self, identity='request-value'):
        return replace(Value.parameter(identity), types=frozenset(('str',)))

    def request(self, args, labels=(), state=None):
        return CallRequest('caller', (), 'site', Origin('file', 'benign.py', 'a' * 64), Value(),
                           tuple(args), tuple(labels), state or State(reachable=True),
                           tuple('proof-' + str(i) for i in range(len(args))))

    def object(self, fields, **changes):
        obj = HeapObject(fields=tuple(sorted(fields.items())), **changes)
        return Value(points=frozenset(('object',))), State(reachable=True).object('object', obj)

    def pick(self, args, target='builtin.open', labels=(), state=None, model=None):
        return select_usage(self.request(args, labels, state), model or self.path_model, target, self.bounds)

    def test_direct_path_source_and_proof_slot_are_preserved(self):
        value = self.source(); row = self.pick((value, self.literal('r')))
        self.assertEqual((row.index, row.value.sources), (0, value.sources)); self.assertFalse(row.suppressed)

    def test_constant_path_is_not_promoted_to_a_source(self):
        row = self.pick((self.literal('/srv/files/readme.txt'),))
        self.assertFalse(row.value.sources); self.assertFalse(row.gaps)

    def test_named_file_uses_actual_physical_index(self):
        row = self.pick((self.literal('r'), self.source()), labels=('mode', 'file'))
        self.assertEqual(row.index, 1); self.assertTrue(row.value.sources)

    def test_positional_keyword_collision_is_unknown(self):
        self.assertIsNone(self.pick((self.source(), self.source()), labels=('', 'file')).value)

    def test_repeated_keyword_is_unknown_even_if_unrelated(self):
        row = self.pick((self.source(), self.literal('r'), self.literal('r')), labels=('', 'mode', 'mode'))
        self.assertEqual(row.gaps, ('usage_argument_shape_unknown',))

    def test_spread_and_label_mismatch_are_unknown(self):
        for labels in (('**',), ('file', 'mode')):
            self.assertIsNone(self.pick((self.source(),), labels=labels).value)

    def test_known_absolute_flask_root_confines_child_conditionally(self):
        row = self.pick((self.literal('/srv/static'), self.source()), target='flask.send_from_directory')
        self.assertTrue(row.suppressed); self.assertEqual(row.index, 1); self.assertTrue(row.conditions)

    def test_windows_literal_root_uses_lexical_semantics_only(self):
        row = self.pick((self.literal('C:\\service\\static'), self.source()), target='flask.send_from_directory')
        self.assertTrue(row.suppressed)

    def test_relative_flask_root_is_not_declared_safe(self):
        row = self.pick((self.literal('static'), self.source()), target='flask.send_from_directory')
        self.assertFalse(row.suppressed); self.assertIn('file_response_root_not_explicit_literal_absolute', row.gaps)

    def test_windows_root_without_drive_is_not_explicit_absolute_root(self):
        row = self.pick((self.literal('\\service\\static'), self.source()), target='flask.send_from_directory')
        self.assertFalse(row.suppressed); self.assertTrue(row.gaps)

    def test_flask_source_directory_not_child_is_selected(self):
        root = self.source('root'); row = self.pick((root, self.literal('readme.txt')), target='flask.send_from_directory')
        self.assertEqual((row.index, row.value.sources), (0, root.sources)); self.assertFalse(row.suppressed)

    def test_flask_unknown_directory_preserves_gap(self):
        row = self.pick((Value.unknown('unknown-base'), self.source()), target='flask.send_from_directory')
        self.assertFalse(row.suppressed); self.assertIn('unknown-base', row.gaps)

    def test_flask_directory_keyword_order_keeps_original_proof_slot(self):
        row = self.pick((self.source(), self.literal('/srv/static')), labels=('path', 'directory'), target='flask.send_from_directory')
        self.assertTrue(row.suppressed); self.assertEqual(row.index, 0)

    def test_missing_flask_child_is_a_gap_not_suppression(self):
        row = self.pick((self.literal('/srv/static'),), target='flask.send_from_directory')
        self.assertFalse(row.suppressed); self.assertTrue(row.gaps)

    def test_unknown_child_object_is_not_suppressed(self):
        obj, state = self.object({'name': self.source()})
        row = self.pick((self.literal('/srv/static'), obj), target='flask.send_from_directory', state=state)
        self.assertFalse(row.suppressed); self.assertIn('file_response_child_path_shape_unknown', row.gaps)

    def test_send_file_filelike_object_does_not_invent_filename_path(self):
        obj, state = self.object({'filename': self.source()})
        row = self.pick((obj,), target='flask.send_file', state=state)
        self.assertIsNone(row.value); self.assertIn('file_response_object_not_path', row.gaps)

    def test_sql_text_only_projects_actual_text_source(self):
        obj, state = self.object({'text': self.source('query'), 'values': self.source('bound-value')})
        row = self.pick((obj,), model=self.query_model, state=state)
        self.assertEqual(row.value.sources, {'query'}); self.assertEqual(row.index, 0)

    def test_sql_bound_values_do_not_become_query_structure(self):
        obj, state = self.object({'text': self.literal('SELECT 1'), 'values': self.source('bound-value')})
        row = self.pick((obj,), model=self.query_model, state=state)
        self.assertFalse(row.value.sources)

    def test_missing_query_text_does_not_fall_back_to_values(self):
        obj, state = self.object({'values': self.source('bound-value')})
        row = self.pick((obj,), model=self.query_model, state=state)
        self.assertIsNone(row.value); self.assertTrue(row.gaps)

    def test_http_options_collect_only_named_destination_fields(self):
        obj, state = self.object({'hostname': self.source('host'), 'protocol': self.literal('https:'),
                                  'headers': self.source('header'), 'body': self.source('body'), 'path': self.source('path')})
        row = self.pick((obj,), target='https.request', state=state, model=self.url_model)
        self.assertEqual(row.value.sources, {'host'}); self.assertEqual(row.index, 0)

    def test_constant_host_with_header_source_is_not_destination_source(self):
        obj, state = self.object({'hostname': self.literal('example.invalid'), 'headers': self.source()})
        row = self.pick((obj,), target='http.get', state=state, model=self.url_model)
        self.assertFalse(row.value.sources)

    def test_only_unrelated_options_remain_unresolved_not_tainted_destination(self):
        obj, state = self.object({'headers': self.source()})
        row = self.pick((obj,), target='http.request', state=state, model=self.url_model)
        self.assertIsNone(row.value); self.assertTrue(row.gaps)

    def test_nonplain_option_object_is_not_a_declared_host(self):
        obj, state = self.object({'hostname': self.source()}, plain=False)
        row = self.pick((obj,), target='https.get', state=state, model=self.url_model)
        self.assertIsNone(row.value); self.assertIn('usage_object_not_plain_or_missing', row.gaps)

    def test_unknown_option_property_preserves_gap_without_collecting_it(self):
        obj, state = self.object({'hostname': self.literal('example.invalid')}, unknown_field=self.source('unknown-key'))
        row = self.pick((obj,), target='https.request', state=state, model=self.url_model)
        self.assertFalse(row.value.sources); self.assertIn('usage_object_unknown_field', row.gaps)

    def test_multiple_option_aliases_keep_known_sources_and_ambiguity(self):
        obj, state = self.object({'hostname': self.source('first')})
        state = state.object('second', HeapObject(fields=(('hostname', self.source('second')),)))
        obj = replace(obj, points=frozenset(('object', 'second')))
        row = self.pick((obj,), target='http.request', state=state, model=self.url_model)
        self.assertEqual(row.value.sources, {'first', 'second'}); self.assertIn('usage_object_receiver_not_unique', row.gaps)

    def test_url_string_is_not_confused_with_options(self):
        row = self.pick((self.source(),), target='https.get', model=self.url_model)
        self.assertEqual(row.value.sources, {'request-value'})

    def test_url_plus_object_override_is_explicitly_partial(self):
        obj, state = self.object({'hostname': self.source()})
        row = self.pick((self.literal('https://example.invalid/'), obj), target='https.request', state=state, model=self.url_model)
        self.assertFalse(row.value.sources); self.assertIn('request_url_options_override_not_projected', row.gaps)
