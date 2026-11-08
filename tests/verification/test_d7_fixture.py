# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D7 component checks use SQLite directly; no HTTP target is started here."""

import hashlib
import importlib.util
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tools" / "d7_lab" / "fixtures"
sys.path.insert(0, str(FIXTURES))

import fixed
import normal
import seed
import server
import vulnerable

collector_spec = importlib.util.spec_from_file_location("d7_test_collector", ROOT / "tools" / "d7_lab" / "collector.py")
collector = importlib.util.module_from_spec(collector_spec)
collector_spec.loader.exec_module(collector)


class FixtureComponents(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.database = self.root / "seed.db"
        seed.create_seed(self.database)
        self.initial_digest = hashlib.sha256(self.database.read_bytes()).hexdigest()

    def tearDown(self):
        self.temp.cleanup()

    def observe(self, module, value):
        connection = server.connect_readonly(self.database)
        try:
            return server.execute_observed(connection, module.query_spec, value,
                                           "component-request", "a" * 32)
        finally:
            connection.close()

    def test_actual_sqlite_boolean_difference_is_recorded_with_request_binding(self):
        observed = {value: self.observe(vulnerable, value) for value in
                    ("7", "9", "7 AND (1=1)", "7 AND (1=2)")}
        expected = [{"id": 7, "marker": "synthetic-seven"}]
        self.assertEqual(observed["7"]["items"], expected)
        self.assertEqual(observed["7 AND (1=1)"]["items"], expected)
        self.assertEqual(observed["7 AND (1=2)"]["items"], [])
        self.assertEqual(observed["9"]["items"], [])
        for value, record in observed.items():
            self.assertEqual(record["request_id"], "component-request")
            self.assertEqual(record["instance_nonce"], "a" * 32)
            self.assertEqual(record["trace"], [record["sql_template"]])
            self.assertEqual(record["parameters"], [])
            self.assertIsNone(record["error"])
            self.assertTrue(record["trace_complete"])

    def test_normal_and_fixed_bind_the_whole_expression_and_keep_normal_function(self):
        for module in (normal, fixed):
            for value in ("7", "9", "7 AND (1=1)", "7 AND (1=2)"):
                with self.subTest(module=module.__name__, value=value):
                    observed = self.observe(module, value)
                    self.assertIsNone(observed["error"])
                    self.assertTrue(observed["trace_complete"])
                    self.assertEqual(observed["parameters"], [value])
                    self.assertEqual(observed["trace"],
                                     ["SELECT id, marker FROM items WHERE id = '" + value + "' ORDER BY id"])
                    self.assertEqual(observed["items"], [{"id": 7, "marker": "synthetic-seven"}]
                                     if value == "7" else [])

    def test_readonly_authorizer_blocks_write_attach_metadata_and_function(self):
        connection = server.connect_readonly(self.database)
        try:
            statements = ("DELETE FROM items", "UPDATE items SET marker='changed'",
                          "CREATE TABLE unexpected (x)", "ATTACH ':memory:' AS other",
                          "SELECT name FROM sqlite_master", "SELECT sqlite_version()")
            for statement in statements:
                with self.subTest(statement=statement):
                    with self.assertRaises(sqlite3.DatabaseError):
                        connection.execute(statement).fetchall()
        finally:
            connection.close()
        self.assertEqual(hashlib.sha256(self.database.read_bytes()).hexdigest(), self.initial_digest)

    def test_original_seed_cannot_be_overwritten(self):
        with self.assertRaises(FileExistsError):
            seed.create_seed(self.database)
        self.assertEqual(hashlib.sha256(self.database.read_bytes()).hexdigest(), self.initial_digest)

    def test_withheld_delivery_still_executes_real_query_and_does_not_create_false_trace(self):
        directory = self.root / "withheld"
        runtime = server.Runtime(self.database, directory, "vulnerable", "a" * 32, "withheld")
        observed = runtime.query("7 AND (1=1)", "request-withheld")
        self.assertEqual(observed["items"], [{"id": 7, "marker": "synthetic-seven"}])
        self.assertTrue(observed["trace_complete"])
        runtime.close()
        self.assertFalse((directory / "queries.jsonl").exists())
        journal = [json.loads(line) for line in (directory / "journal.jsonl").read_text().splitlines()]
        self.assertEqual(journal[0]["trace_delivery"], "withheld")
        self.assertEqual(journal[0]["trace_setting_source"], "operator_environment")
        self.assertEqual(journal[-1]["event"], "exit_intent")

    def test_enabled_query_log_is_correlated_durable_and_never_overwritten(self):
        directory = self.root / "enabled"
        runtime = server.Runtime(self.database, directory, "normal", "b" * 32, "enabled")
        runtime.query("7", "first")
        runtime.query("9", "second")
        runtime.close()
        lines = [json.loads(line) for line in (directory / "queries.jsonl").read_text().splitlines()]
        self.assertEqual([line["sequence"] for line in lines], [1, 2])
        self.assertEqual([line["request_id"] for line in lines], ["first", "second"])
        with self.assertRaises(FileExistsError):
            server.Runtime(self.database, directory, "normal", "b" * 32, "enabled")

    def test_template_fix_diff_is_only_sql_binding(self):
        import difflib
        before = (FIXTURES / "vulnerable.py").read_text().splitlines()
        after = (FIXTURES / "fixed.py").read_text().splitlines()
        changed = [line for line in difflib.ndiff(before, after) if line.startswith(("+ ", "- "))]
        self.assertEqual(len(changed), 4)
        self.assertTrue(all(line[2:].lstrip().startswith(("sql =", "return sql,")) for line in changed))

    def test_collector_rejects_unbound_public_url_loopback_and_nonfixed_port(self):
        baseline = {"analysis_id": "component", "host": "172.30.10.2", "port": 8080,
                    "instance_nonce": "a" * 32}
        collector.validate_binding(baseline)
        for field, value in (("host", "https://example.org"), ("host", "8.8.8.8"),
                             ("host", "127.0.0.1"), ("host", "::1"), ("port", 80)):
            with self.subTest(field=field, value=value):
                with self.assertRaises(ValueError):
                    collector.validate_binding({**baseline, field: value})

    def test_collector_formal_failure_stops_without_unbounded_retries(self):
        binding = {"analysis_id": "component", "host": "172.30.10.2", "port": 8080,
                   "instance_nonce": "a" * 32}
        calls = []

        def simulated_request(bound, output, phase, symbol, path):
            calls.append((phase, symbol))
            return {"phase": phase, "symbol": symbol, "error": "simulated_transport_failure"
                    if symbol == "T" else None}

        with patch.object(collector, "request_once", side_effect=simulated_request):
            result = collector.collect(binding, self.root / "component-collection")
        self.assertEqual(calls, [("readiness", "health"), ("formal", "M"),
                                 ("formal", "B"), ("formal", "T")])
        self.assertFalse(result["completed"])
        self.assertEqual(result["formal_requests_started"], 3)

    def test_collector_readiness_failure_never_becomes_formal_execution(self):
        binding = {"analysis_id": "component", "host": "172.30.10.2", "port": 8080,
                   "instance_nonce": "a" * 32}
        with patch.object(collector, "request_once", return_value={"phase": "readiness", "error": "simulated"}) as request:
            with patch.object(collector.time, "sleep"):
                result = collector.collect(binding, self.root / "readiness-failure")
        self.assertEqual(request.call_count, 3)
        self.assertEqual(result["formal_requests_started"], 0)
        self.assertFalse(result["completed"])

    def test_http10_original_socket_keeps_total_deadline_and_partial_body(self):
        binding = {"analysis_id": "component", "host": "172.30.10.2", "port": 8080,
                   "instance_nonce": "a" * 32}
        output = self.root / "deadline"
        output.mkdir()
        clock = [0.0]
        timeouts = []

        class FakeSocket:
            def settimeout(self, remaining):
                timeouts.append(remaining)

        class FakeResponse:
            status = 200
            def getheaders(self):
                return [("Content-Length", "3")]
            def getheader(self, field):
                return "3"
            def read1(self, amount):
                clock[0] += 3.0
                return b"x"

        class FakeConnection:
            def __init__(self, *args, **kwargs):
                self.sock = FakeSocket()
            def connect(self):
                pass
            def request(self, *args, **kwargs):
                pass
            def getresponse(self):
                self.sock = None  # HTTP/1.0 closes HTTPConnection's own reference.
                return FakeResponse()
            def close(self):
                pass

        with patch.object(collector.http.client, "HTTPConnection", FakeConnection):
            with patch.object(collector.time, "monotonic", side_effect=lambda: clock[0]):
                result = collector.request_once(binding, output, "formal", "B", "/items?id=7")
        self.assertIn("request_total_deadline_exceeded", result["error"])
        self.assertIn(2.0, timeouts)
        self.assertEqual((output / result["relative_dir"] / "body.bin").read_bytes(), b"xx")


if __name__ == "__main__":
    unittest.main(verbosity=2)
