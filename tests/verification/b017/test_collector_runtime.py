# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline boundaries, with mocked transport; never a target execution."""
from pathlib import Path
import json
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT/'tools/b017_blackbox'))
import collector
import runner

class CollectorBoundaries(unittest.TestCase):
    def setUp(self):
        folder = ROOT/'runtime/b017/test-temp'
        folder.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(prefix='offline-collector-', dir=folder)
        self.case = Path(self.temporary.name)/'case'
        (self.case/'original').mkdir(parents=True)
        collector.write(self.case/'original/scope.json', {'analysis_id': 'offline-transport-fixture'})
    def tearDown(self):
        self.temporary.cleanup()
    def transport(self, cookie=False, leak=False):
        canary = 'fixture-cookie-value-8f98f7b6ab7d'
        class Sock:
            def shutdown(self, _how): pass
            def close(self): pass
        class Response:
            status = 200
            def getheader(self, name, default=''): return 'application/json'
            def getheaders(self): return [('Set-Cookie', 'sid='+canary+'; HttpOnly')] if cookie else []
            def read(self, _limit):
                product = {'id': 1, 'description': canary if leak else 'fixture product'}
                return json.dumps({'status': 'success', 'data': [product]}).encode()
        class Connection:
            def __init__(self, host, port, timeout):
                self.sock = Sock()
                assert host == '127.0.0.1' and port == 18779 and timeout == 5
            def connect(self): pass
            def request(self, method, path, headers):
                assert method == 'GET' and path.startswith('/rest/products/search?')
            def getresponse(self): return Response()
            def close(self): pass
        return Connection, canary
    def test_unexpected_cookie_values_retained_but_never_written(self):
        connection, canary = self.transport(cookie=True)
        with patch.object(collector.http.client, 'HTTPConnection', connection):
            values, record = collector.collect(self.case, time.monotonic()+30)
        self.assertIn(canary.encode(), values)
        self.assertEqual(record['formal_requests_started'], 15)
        for path in self.case.rglob('*'):
            if path.is_file(): self.assertNotIn(canary.encode(), path.read_bytes())
        receipt = collector.seal(self.case, values)
        self.assertEqual(receipt['status'], 'scanned')
    def test_known_value_in_body_refused_before_first_body_write(self):
        connection, _ = self.transport(cookie=True, leak=True)
        with patch.object(collector.http.client, 'HTTPConnection', connection):
            values, record = collector.collect(self.case, time.monotonic()+30)
        self.assertEqual(record['aborted_reason'], 'literal_secret_in_body')
        self.assertFalse(list(self.case.rglob('body.json')))
    def test_actual_empty_secret_set_is_explicitly_not_applicable(self):
        connection, _ = self.transport()
        with patch.object(collector.http.client, 'HTTPConnection', connection):
            values, _ = collector.collect(self.case, time.monotonic()+30)
        receipt = collector.seal(self.case, values)
        self.assertEqual(receipt['observed_secret_values'], 0)
        self.assertEqual(receipt['status'], 'not_applicable_empty_observed_set')
    def test_sensitive_header_echo_is_refused_before_disk(self):
        connection, canary = self.transport(cookie=True)
        original = connection.getresponse
        def response(instance):
            obj = original(instance)
            obj.getheader = lambda name, default='': 'application/json; x-value='+canary
            return obj
        connection.getresponse = response
        with patch.object(collector.http.client, 'HTTPConnection', connection):
            _, record = collector.collect(self.case, time.monotonic()+30)
        self.assertEqual(record['aborted_reason'], 'private_header_value')
        for path in self.case.rglob('*'):
            if path.is_file(): self.assertNotIn(canary.encode(), path.read_bytes())
    def test_late_value_leak_cannot_get_scan_receipt(self):
        collector.write(self.case/'original/late.json', {'bad': 'fixture-canary-keep-private'})
        with self.assertRaisesRegex(RuntimeError, 'literal_secret_found'):
            collector.seal(self.case, [b'fixture-canary-keep-private'])
        self.assertFalse((self.case/'literal-scan.json').exists())
    def test_management_deadline_prevents_another_rpc(self):
        with patch.object(runner, 'RPC_DEADLINE', time.monotonic()-1), patch.object(runner.subprocess, 'run') as call:
            with self.assertRaisesRegex(RuntimeError, 'management_total_deadline'):
                runner.docker(['inspect', 'irrelevant'])
            call.assert_not_called()
    def test_wrong_container_identity_is_not_retired(self):
        with self.assertRaisesRegex(RuntimeError, 'resource_identity_conflict'):
            runner.identity({'Id': 'other', 'Image': 'image', 'Config': {'Labels': {'b017_run': 'run'}}}, 'expected', 'run', {'local_image_id': 'image'})

if __name__ == '__main__':
    unittest.main()
