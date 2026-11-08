"""Offline transport guards; network is always replaced before worker calls.

The one real process test runs only a private stdlib sleep/captured-prefix fixture.
These checks are neither live OSV results nor the approved Django positive.
"""
from pathlib import Path
import json
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from d6_advisory import osv


class FakeSocket:
    def settimeout(self, timeout):
        assert 0 < timeout <= osv.READ_SECONDS


class FakeResponse:
    def __init__(self, raw, *, status=200, length=None, encoding="identity"):
        self.raw, self.status = raw, status
        self.headers = {"Content-Length": str(len(raw)) if length is None else str(length), "Content-Encoding": encoding}
    def getheader(self, name, default=None):
        return self.headers.get(name, default)
    def getheaders(self):
        return list(self.headers.items())
    def read1(self, n):
        part, self.raw = self.raw[:n], self.raw[n:]
        return part


class FakeConnection:
    def __init__(self, response):
        self.response, self.sock, self.calls, self.closed = response, FakeSocket(), [], False
    def connect(self):
        pass
    def request(self, *args, **kwargs):
        self.calls.append((args, kwargs))
    def getresponse(self):
        return self.response
    def close(self):
        self.closed = True


class OSVOfflineChecks(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
    def tearDown(self):
        self.temp.cleanup()
    def request(self, folder, *, host=osv.HOST, payload=None):
        folder.mkdir()
        value = {"schema": "d6-osv-request/v1", "host": host, "port": 443, "tls_verification": True,
                 "method": "POST", "path": "/v1/query", "body": payload or {"package": {"ecosystem": "PyPI", "name": "django"}, "version": "4.2.2"},
                 "started_at": osv.utc(), "retry": False, "target_access": False, "rpc_timeout_seconds": 5}
        osv.write_new(folder / "request.json", osv.encoded(value))
        return folder / "request.json"
    def worker(self, response):
        request = self.request(self.root / "rpc")
        conn = FakeConnection(response)
        with mock.patch.object(osv.http.client, "HTTPSConnection", return_value=conn) as factory:
            self.assertEqual(osv._rpc_worker(request), 0)
        self.assertEqual(factory.call_args.args, ("api.osv.dev", 443))
        self.assertTrue(factory.call_args.kwargs["context"].check_hostname)
        self.assertTrue(conn.closed)
        return json.loads((request.parent / "worker-result.json").read_bytes()), (request.parent / "response.raw").read_bytes(), conn

    def test_complete_response_preserves_exact_original_bytes(self):
        original = b'{"vulns": [], "next_page_token": ""}\n'
        result, raw, conn = self.worker(FakeResponse(original))
        self.assertEqual(raw, original)
        self.assertIsNone(result["error"])
        self.assertTrue(result["body_complete"])
        self.assertEqual(len(conn.calls), 1)

    def test_valid_json_prefix_with_short_content_length_is_not_complete(self):
        result, raw, _ = self.worker(FakeResponse(b"{}", length=20))
        self.assertEqual(raw, b"{}")
        self.assertEqual(result["error"], "CONTENT_LENGTH_MISMATCH")
        self.assertFalse(result["body_complete"])

    def test_redirect_is_retained_as_failure_without_second_request(self):
        result, raw, conn = self.worker(FakeResponse(b'{"moved":true}', status=302))
        self.assertEqual(result["error"], "HTTP_STATUS_302")
        self.assertEqual(len(conn.calls), 1)
        self.assertEqual(raw, b'{"moved":true}')

    def test_oversize_stream_keeps_bounded_prefix_and_marks_truncated(self):
        response = FakeResponse(b"x" * (osv.MAX_BODY_BYTES + 100))
        del response.headers["Content-Length"]
        result, raw, _ = self.worker(response)
        self.assertEqual(len(raw), osv.MAX_BODY_BYTES + 1)
        self.assertEqual(result["error"], "RESPONSE_SIZE_LIMIT")
        self.assertTrue(result["body_truncated"])
        self.assertFalse(result["body_complete"])

    def test_duplicate_key_json_keeps_original_and_fails(self):
        original = b'{"vulns":[],"vulns":[]}'
        result, raw, _ = self.worker(FakeResponse(original))
        self.assertEqual(result["error"], "DUPLICATE_JSON_KEY")
        self.assertEqual(raw, original)

    def test_nonfinite_numeric_json_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "NONFINITE_JSON"):
            osv.json_value(b'{"x":1e999}')

    def test_noncanonical_or_nonexact_identity_never_starts_helper(self):
        client = osv.OSV(self.root / "evidence")
        with mock.patch.object(osv, "_run_helper") as helper:
            for name, version in (("Django", "4.2.2"), ("foo--bar", "1"), ("django", ">=4"), ("django", "4.2rc1"), ("https://elsewhere", "1")):
                with self.subTest(name=name, version=version), self.assertRaises(ValueError):
                    client.query(name, version)
            helper.assert_not_called()
        self.assertEqual(list(client.root.iterdir()), [])

    def test_worker_rejects_tampered_host_before_any_network(self):
        request = self.request(self.root / "rpc", host="127.0.0.1")
        with mock.patch.object(osv.http.client, "HTTPSConnection") as factory, self.assertRaisesRegex(ValueError, "FIXED_OSV_REQUEST_REQUIRED"):
            osv._rpc_worker(request)
        factory.assert_not_called()
        self.assertFalse((request.parent / "response.raw").exists())

    def test_actual_isolated_worker_cli_rejects_foreign_host(self):
        request = self.request(self.root / "rpc", host="127.0.0.1")
        command = osv._helper_command(request)
        self.assertEqual(command[1:4], ["-I", "-S", "-B"])
        completed = subprocess.run(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                   stderr=subprocess.PIPE, timeout=5, check=False)
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn(b"FIXED_OSV_REQUEST_REQUIRED", completed.stderr)
        self.assertEqual(completed.stdout, b"")
        self.assertFalse((request.parent / "response.raw").exists())

    def test_actual_private_sleep_process_times_out_preserves_prefix_and_exits(self):
        client = osv.OSV(self.root / "evidence")
        captured = []
        original_popen = subprocess.Popen
        def launch(*args, **kwargs):
            proc = original_popen(*args, **kwargs)
            captured.append(proc)
            return proc
        def command(request):
            return [sys.executable, "-I", "-S", "-B", "-c",
                    "from pathlib import Path; import sys,time; Path(sys.argv[1]).write_bytes(b'{'); time.sleep(30)", str(request.parent / "response.raw")]
        started = time.monotonic()
        with mock.patch.object(osv, "RPC_SECONDS", 1.5), mock.patch.object(osv, "_helper_command", side_effect=command), mock.patch.object(osv.subprocess, "Popen", side_effect=launch):
            with self.assertRaises(osv.SourceFailure) as failure:
                client.query("django", "4.2.2")
        elapsed = time.monotonic() - started
        self.assertEqual(failure.exception.code, "RPC_TIME_LIMIT")
        self.assertLess(elapsed, 4)
        self.assertEqual(len(captured), 1)
        self.assertIsNotNone(captured[0].poll())
        folder = client.root / "query-page-01"
        meta = json.loads((folder / "response.json").read_bytes())
        self.assertFalse(meta["body_complete"])
        self.assertTrue(meta["helper"]["exit_confirmed"])
        self.assertTrue(meta["helper"]["timed_out"])
        self.assertEqual((folder / "response.raw").read_bytes(), b"{")
        self.assertEqual(meta["sha256"], osv.digest(b"{"))

    def test_unconfirmed_helper_prevents_any_followup_exchange(self):
        client = osv.OSV(self.root / "evidence")
        facts = {"started": True, "pid": 123, "exit_code": None, "exit_confirmed": False, "timed_out": True, "termination_attempts": []}
        with mock.patch.object(osv, "_run_helper", return_value=facts) as helper:
            for _ in range(2):
                with self.assertRaises(osv.SourceFailure) as failure:
                    client.query("django", "4.2.2")
                self.assertEqual(failure.exception.code, "RPC_HELPER_EXIT_UNCONFIRMED")
            self.assertEqual(helper.call_count, 1)
        meta = json.loads((client.root / "query-page-01/response.json").read_bytes())
        self.assertTrue(meta["raw_snapshot_only"])
        self.assertFalse(meta["body_complete"])

    def test_empty_first_page_with_token_is_not_mistaken_for_complete(self):
        client = osv.OSV(self.root / "evidence")
        with mock.patch.object(client, "exchange", side_effect=[{"vulns": [], "next_page_token": "next"}, {"vulns": [{"id": "PYSEC-X"}]}]) as exchange:
            result = client.query("django", "4.2.2")
        self.assertTrue(result["complete"])
        self.assertEqual(len(result["pages"]), 2)
        self.assertEqual(exchange.call_args_list[1].args[1]["page_token"], "next")

    def test_repeated_page_token_blocks_instead_of_returning_no_hit(self):
        client = osv.OSV(self.root / "evidence")
        with mock.patch.object(client, "exchange", return_value={"vulns": [], "next_page_token": "loop"}) as exchange:
            with self.assertRaises(osv.SourceFailure) as failure:
                client.query("django", "4.2.2")
        self.assertEqual(failure.exception.code, "PAGE_TOKEN_INVALID_OR_REPEATED")
        self.assertEqual(exchange.call_count, 2)

    def test_page_limit_is_incomplete_not_a_success(self):
        client = osv.OSV(self.root / "evidence")
        pages = [{"vulns": [], "next_page_token": str(index)} for index in range(osv.MAX_PAGES)]
        with mock.patch.object(client, "exchange", side_effect=pages):
            with self.assertRaises(osv.SourceFailure) as failure:
                client.query("django", "4.2.2")
        self.assertEqual(failure.exception.code, "PAGE_LIMIT_INCOMPLETE")

    def test_query_error_object_is_not_mistaken_for_an_empty_success(self):
        client = osv.OSV(self.root / "evidence")
        with mock.patch.object(client, "exchange", return_value={"error": "source unavailable"}):
            with self.assertRaises(osv.SourceFailure) as failure:
                client.query("django", "4.2.2")
        self.assertEqual(failure.exception.code, "QUERY_RESPONSE_FIELDS_INVALID")

    def test_detail_cannot_be_replaced_by_alias(self):
        client = osv.OSV(self.root / "evidence")
        with mock.patch.object(client, "exchange", return_value={"id": "GHSA-alias", "aliases": ["PYSEC-2023-100"]}):
            with self.assertRaises(osv.SourceFailure) as failure:
                client.detail("PYSEC-2023-100")
        self.assertEqual(failure.exception.code, "DETAIL_ID_MISMATCH")

    def test_launch_failure_is_evidenced_without_fake_helper_or_body(self):
        client = osv.OSV(self.root / "evidence")
        with mock.patch.object(osv.subprocess, "Popen", side_effect=OSError("controlled offline launch failure")):
            with self.assertRaises(osv.SourceFailure) as failure:
                client.query("django", "4.2.2")
        self.assertEqual(failure.exception.code, "RPC_HELPER_START_FAILED")
        meta = json.loads((client.root / "query-page-01/response.json").read_bytes())
        self.assertFalse(meta["helper"]["started"])
        self.assertTrue(meta["helper"]["exit_confirmed"])
        self.assertFalse(meta["body_complete"])
        self.assertEqual(meta["bytes"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
