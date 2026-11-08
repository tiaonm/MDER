"""诊断旁路纯契约：只用作者良性字节，不运行引擎、Docker、目标或AI。"""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))
from tools.native_i3_v4 import diagnostics as d


class DiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.raw = b'\xef\xbb\xbfhello\r\nworld\n'
        self.entry = {'path': 'benign.py', 'bytes': len(self.raw), 'sha256': sha256(self.raw).hexdigest()}
        self.job = {'task_id': 'task-d142', 'workspace': 'workspace-d142', 'project_id': 'project-d142',
            'snapshot_id': 'snapshot-d142', 'composition_sha256': 'a' * 64,
            'rule_pack_sha256': 'b' * 64, 'model_pack_sha256': 'c' * 64, 'files': [self.entry]}
        self.span = {'start_byte': 3, 'end_byte': 8,
            'start_line': 1, 'end_line': 1, 'start_column_byte': 3, 'end_column_byte': 8}
        self.event = {'schema': 'e-eval-diag/1', 'seq': 1, 'stage': 'evaluation', 'function_id': 'function.1234',
            'node_id': 'expr.1234', 'target': 'sqlite3.Cursor.execute',
            'model_id': 'model.benign', 'path': self.entry['path'],
            'file_sha256': self.entry['sha256'], 'span': self.span,
            'normal_before': True, 'normal_after': None, 'sink_evaluated': None,
            'args': [{'slot': 0, 'sources': None, 'unknowns': ['unbound_parameter'],
                           'init': ['value'], 'types': ['str']}]}
        self.reader = lambda entry: self.raw

    def collector(self, **limits):
        return d.DiagnosticCollector(self.job, source_reader=self.reader, **limits)

    def parse(self, raw, **kwargs):
        return d.parse_eval_diagnostics(raw, self.job, source_reader=kwargs.get('source_reader', self.reader))

    def bytes(self, event=None):
        collector = self.collector()
        self.assertTrue(collector.observe(self.event if event is None else event))
        self.assertTrue(collector.observe({'schema': 'e-eval-diag/1', 'seq': 2, 'stage': 'summary',
            'event_count': 1, 'truncated': False, 'dropped': 0}))
        return collector.finish()

    def records(self, raw):
        return [json.loads(line[len(d.PREFIX):]) for line in raw.splitlines() if line.startswith(d.PREFIX)]

    def encoded_records(self, records):
        return b''.join(d.PREFIX + json.dumps(row, separators=(',', ':')).encode() + b'\n' for row in records)

    def test_roundtrip_keeps_exact_source_and_real_normal_unknown(self):
        result = self.parse(self.bytes())
        self.assertEqual(result['state'], 'complete')
        event = result['events'][0]['event']
        self.assertIsNone(event['normal_after'])
        self.assertIsNone(event['args'][0]['sources'])
        self.assertIsNone(event['sink_evaluated'])
        self.assertEqual(event['span'], self.span)
        self.assertEqual(result['source_validation'], 'exact_bytes')
        self.assertFalse(result['candidate_evidence'])
        self.assertFalse(result['security_confirmation'])

    def test_empty_collection_still_has_summary_without_invented_events(self):
        collector = self.collector()
        raw = collector.finish()
        self.assertEqual(collector.finish(), raw)
        self.assertFalse(collector.observe(self.event))
        result = self.parse(raw)
        self.assertEqual(result['state'], 'missing')
        self.assertIn('engine_summary_missing', result['errors'])
        self.assertEqual(result['events'], [])
        self.assertEqual(result['summary']['value']['accepted_events'], 0)

    def test_event_limit_truncates_only_diagnostics_and_counts_drops(self):
        collector = self.collector(max_events=2)
        self.assertTrue(collector.observe(self.event))
        following = deepcopy(self.event); following['seq'] = 2
        self.assertFalse(collector.observe(following))
        result = self.parse(collector.finish())
        self.assertEqual(result['state'], 'truncated')
        self.assertEqual(result['summary']['value']['dropped_events'], 1)

    def test_byte_and_line_limits_keep_valid_final_summary(self):
        collector = self.collector(max_bytes=2048, max_line_bytes=1024)
        event = deepcopy(self.event); event['context'] = ['context.' + 'a' * 128] * 16
        self.assertFalse(collector.observe(event))
        raw = collector.finish()
        self.assertLessEqual(len(raw), 2048)
        self.assertEqual(self.parse(raw)['state'], 'truncated')
        for kwargs in ({'max_events': 513}, {'max_bytes': d.MAX_BYTES + 1}, {'max_line_bytes': 8193}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.collector(**kwargs)

    def test_secret_or_source_text_fields_are_dropped_without_echo(self):
        for key in ('constants', 'source_text', 'sql', 'command', 'environment', 'password', 'repr'):
            collector = self.collector()
            event = deepcopy(self.event); event[key] = 'DO_NOT_WRITE_PRIVATE_MATERIAL'
            self.assertFalse(collector.observe(event))
            raw = collector.finish()
            self.assertNotIn(b'DO_NOT_WRITE_PRIVATE_MATERIAL', raw)
            self.assertEqual(self.parse(raw)['state'], 'invalid')

    def test_argument_constants_are_not_an_allowed_abstract_projection(self):
        event = deepcopy(self.event); event['args'][0]['constants'] = ['DO_NOT_WRITE']
        collector = self.collector(); self.assertFalse(collector.observe(event))
        self.assertNotIn(b'DO_NOT_WRITE', collector.finish())

    def test_foreign_task_snapshot_and_composition_are_rejected(self):
        for key in ('task_id', 'snapshot_id', 'composition_sha256', 'rule_pack_sha256', 'model_pack_sha256'):
            rows = self.records(self.bytes())
            rows[0]['binding'][key] = 'different'
            self.assertEqual(self.parse(self.encoded_records(rows))['state'], 'invalid')

    def test_wrong_source_path_hash_or_span_context_is_rejected(self):
        for mutate in (lambda e: e.update(path='other.py'),
                       lambda e: e.update(file_sha256='d' * 64),
                       lambda e: e['span'].update(start_column_byte=999),
                       lambda e: e['span'].update(end_byte=999)):
            rows = self.records(self.bytes()); mutate(rows[0]['event'])
            self.assertEqual(self.parse(self.encoded_records(rows))['state'], 'invalid')

    def test_bom_crlf_byte_coordinates_and_source_reader_are_verified(self):
        event = deepcopy(self.event); event['span'].update(start_byte=10, end_byte=15,
            start_line=2, end_line=2, start_column_byte=0, end_column_byte=5)
        self.assertEqual(self.parse(self.bytes(event))['state'], 'complete')
        rows = self.records(self.bytes()); rows[0]['event']['span']['start_byte'] = 1
        self.assertEqual(self.parse(self.encoded_records(rows))['state'], 'invalid')
        self.assertEqual(self.parse(self.bytes(), source_reader=lambda _: b'changed')['state'], 'invalid')
        def secret_reader(_):
            raise ValueError('do_not_echo_private_reader_failure')
        result = self.parse(self.bytes(), source_reader=secret_reader)
        self.assertEqual(result['errors'], ['diagnostic_validation_error'])
        self.assertNotIn('do_not_echo_private_reader_failure', json.dumps(result))

    def test_no_reader_is_explicit_inventory_only_not_exact_coordinate_proof(self):
        result = d.parse_eval_diagnostics(self.bytes(), self.job)
        self.assertEqual(result['source_validation'], 'bounds_only')
        self.assertEqual(result['state'], 'complete')

    def test_raw_stderr_digest_and_line_byte_ranges_are_durable(self):
        prefix = b'NATIVE_I3_ABI {"old":"unchanged"}\n'
        raw = prefix + self.bytes()
        result = self.parse(raw)
        self.assertEqual(result['stderr_ref'], {'bytes': len(raw), 'sha256': sha256(raw).hexdigest()})
        region = result['events'][0]['stderr_range']
        self.assertEqual(region['line'], 2)
        self.assertEqual(region['start_byte'], len(prefix))
        self.assertTrue(raw[region['start_byte']:region['end_byte']].startswith(d.PREFIX))

    def test_missing_summary_partial_line_and_duplicate_json_are_invalid(self):
        raw = self.bytes(); lines = raw.splitlines(keepends=True)
        for bad in (lines[0], raw[:-1], lines[0].replace(b'"kind":"event"', b'"kind":"event","kind":"event"', 1) + b''.join(lines[1:])):
            self.assertEqual(self.parse(bad)['state'], 'invalid')

    def test_duplicate_summary_or_event_after_summary_is_invalid(self):
        lines = self.bytes().splitlines(keepends=True)
        self.assertEqual(self.parse(b''.join(lines + [lines[-1]]))['state'], 'invalid')
        self.assertEqual(self.parse(b''.join(lines[::-1]))['state'], 'invalid')

    def test_summary_counts_and_nonfinite_numbers_cannot_fake_completeness(self):
        rows = self.records(self.bytes()); rows[-1]['summary']['accepted_events'] = 9
        self.assertEqual(self.parse(self.encoded_records(rows))['state'], 'invalid')
        raw = self.bytes().replace(b'"normal_after":null', b'"normal_after":NaN')
        self.assertEqual(self.parse(raw)['state'], 'invalid')

    def test_site_summary_null_origin_and_missing_channel_do_not_assert_no_sink(self):
        event = {'schema': 'e-eval-diag/1', 'seq': 1, 'stage': 'site_summary', 'path': None,
                 'file_sha256': None, 'span': None, 'node_id': None, 'sink_evaluated': None,
                 'registered': True, 'observed': False, 'reason': 'registered_eval_not_observed'}
        result = self.parse(self.bytes(event))
        self.assertIsNone(result['events'][0]['event']['sink_evaluated'])
        self.assertEqual(self.parse(b'normal ABI or traceback only\n')['state'], 'missing')

    def test_existing_platform_request_shape_binds_same_job_identity(self):
        request = {'id': self.job['task_id'], 'workspace': self.job['workspace'],
            'snapshot': {'id': self.job['snapshot_id']}, 'specification': {
                'project_id': self.job['project_id'], 'inputs': [self.entry],
                **{key: self.job[key] for key in d.BINDING_FIELDS if key.endswith('_sha256')}}}
        self.assertEqual(d.parse_eval_diagnostics(self.bytes(), request, source_reader=self.reader)['state'], 'complete')


if __name__ == '__main__':
    unittest.main()
