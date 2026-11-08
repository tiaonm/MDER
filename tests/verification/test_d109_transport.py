"""Transport fault controls + real loopback abort; no project/DB execution."""
import errno
import http.client
from http.server import ThreadingHTTPServer
import io
from pathlib import Path
import socket
import struct
import threading
import time
import unittest
from unittest.mock import Mock

from product_console.server import Handler, RequestDisconnected, APIError, peer_disconnect


def bare():
    h = Handler.__new__(Handler)
    h.close_connection = False; h.logs = []; h._response_started = False
    h.log_message = lambda message, *args: h.logs.append(message % args)
    h.log_error = h.log_message
    h.send_response = Mock(); h.headers_common = Mock(); h.send_header = Mock(); h.end_headers = Mock()
    h.wfile = io.BytesIO()
    return h


def abort53():
    error = ConnectionAbortedError(10053, 'control: aborted socket')
    error.winerror = 10053
    return error


class Transport(unittest.TestCase):
    def test_01_10053(self): self.assertTrue(peer_disconnect(abort53()))
    def test_02_reset(self): self.assertTrue(peer_disconnect(ConnectionResetError()))
    def test_03_pipe(self): self.assertTrue(peer_disconnect(BrokenPipeError()))
    def test_04_timeout(self): self.assertTrue(peer_disconnect(TimeoutError()))
    def test_05_errno_abort(self): self.assertTrue(peer_disconnect(OSError(errno.ECONNABORTED, 'closed')))
    def test_06_windows_generic(self):
        e = OSError('control'); e.winerror = 10054
        self.assertTrue(peer_disconnect(e))
    def test_07_io_failure_not_disconnect(self): self.assertFalse(peer_disconnect(OSError(errno.EIO, 'disk')))
    def test_08_permission_not_disconnect(self): self.assertFalse(peer_disconnect(PermissionError()))
    def test_09_unrelated_not_disconnect(self): self.assertFalse(peer_disconnect(ValueError('business')))
    def test_10_header_abort_wraps_exact_stage(self):
        h = bare(); h.end_headers.side_effect = abort53()
        with self.assertRaises(RequestDisconnected) as result: h.send_json(200, {'ordinary': True})
        self.assertEqual(result.exception.stage, 'headers_write')
        self.assertEqual(h.send_response.call_args.args, (200,)); self.assertEqual(h.wfile.getvalue(), b'')
    def test_11_body_abort_no_second_response(self):
        h = bare(); h.wfile = Mock(); h.wfile.write.side_effect = abort53()
        with self.assertRaises(RequestDisconnected): h.send_json(200, {'ordinary': True})
        h.error_response(500, {'error': 'not emitted'})
        self.assertEqual(h.send_response.call_count, 1); self.assertTrue(h.close_connection)
    def test_12_headers_io_not_hidden(self):
        h = bare(); h.end_headers.side_effect = OSError(errno.EIO, 'unexpected')
        with self.assertRaises(OSError): h.send_json(200, {})
    def test_13_error_response_before_headers(self):
        h = bare(); h.error_response(422, {'error': {'code': 'ORDINARY'}})
        self.assertEqual(h.send_response.call_args.args, (422,)); self.assertIn(b'ORDINARY', h.wfile.getvalue())
    def test_14_error_response_after_headers(self):
        h = bare(); h.send_json(200, {'saved': True}); first = h.wfile.getvalue()
        h.error_response(422, {'error': 'late'})
        self.assertEqual(first, h.wfile.getvalue()); self.assertEqual(h.send_response.call_count, 1)
    def test_15_disconnect_while_error_responding(self):
        h = bare(); h.wfile = Mock(); h.wfile.write.side_effect = abort53()
        with self.assertRaises(RequestDisconnected): h.error_response(500, {'error': 'ordinary'})
        self.assertEqual(h.send_response.call_count, 1)
    def test_16_body_read_abort(self):
        h = bare(); h.rfile = Mock(); h.rfile.read.side_effect = abort53()
        with self.assertRaises(RequestDisconnected) as result: h.read_transport(10)
        self.assertEqual(result.exception.stage, 'body_read')
    def test_17_body_read_unknown_error(self):
        h = bare(); h.rfile = Mock(); h.rfile.read.side_effect = OSError(errno.EIO, 'unexpected')
        with self.assertRaises(OSError): h.read_transport(10)
    def test_18_body_read_normal(self):
        h = bare(); h.rfile = io.BytesIO(b'ordinary')
        self.assertEqual(h.read_transport(8), b'ordinary')
    def test_19_disconnect_metadata_does_not_include_error_text(self):
        h = bare(); h.disconnected(ConnectionAbortedError('not-for-log'), 'body_write')
        self.assertTrue(h.close_connection); self.assertNotIn('not-for-log', ' '.join(h.logs))


class AuditHandler(Handler):
    def log_message(self, message, *args): self.server.logs.append(message % args)
    def route(self, path, query):
        if path == '/api/large':
            self.server.entered.set(); self.server.release.wait(3)
            self.send_bytes(200, b'ordinary-' * 1000000)
        elif path == '/api/business-abort':
            raise abort53()  # NOT a socket operation: must remain a service error.
        elif path == '/api/after-response':
            self.send_json(200, {'saved': True}); raise ValueError('ordinary service failure')
        elif path == '/api/reject':
            raise APIError('CONTROL_REJECT', 'ordinary validation', 422)
        else:
            self.send_json(200, {'healthy': True})


class RealHTTP(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(('127.0.0.1', 0), AuditHandler)
        s = self.server
        s.logs = []; s.entered = threading.Event(); s.release = threading.Event()
        s.limiter = threading.BoundedSemaphore(16); s.request_condition = threading.Condition()
        s.active_requests = 0; s.stopping = False; s.execution_admission_lock = threading.RLock()
        s.session = 'ordinary-transport-control'; s.csrf = 'ordinary-control'
        s.origin = 'http://127.0.0.1:' + str(s.server_port)
        s.authorities = {'127.0.0.1:' + str(s.server_port)}
        self.thread = threading.Thread(target=s.serve_forever, daemon=True); self.thread.start()
    def tearDown(self):
        self.server.release.set(); self.server.shutdown(); self.server.server_close(); self.thread.join(5)
        self.assertFalse(self.thread.is_alive())
    def get(self, path):
        connection = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=5)
        connection.request('GET', path, headers={'Cookie': 'd9_session=' + self.server.session})
        response = connection.getresponse(); answer = (response.status, response.read()); connection.close()
        return answer
    def released(self):
        deadline = time.monotonic() + 5
        while self.server.active_requests and time.monotonic() < deadline: time.sleep(.01)
        self.assertEqual(self.server.active_requests, 0)
        count = 0
        while self.server.limiter.acquire(blocking=False): count += 1
        for _ in range(count): self.server.limiter.release()
        self.assertEqual(count, 16)
    def test_20_real_peer_rst_then_server_usable(self):
        sock = socket.create_connection(('127.0.0.1', self.server.server_port), 5)
        sock.sendall(('GET /api/large HTTP/1.0\r\nHost: 127.0.0.1:' + str(self.server.server_port) +
                      '\r\nCookie: d9_session=' + self.server.session + '\r\n\r\n').encode())
        self.assertTrue(self.server.entered.wait(3))
        linger = struct.pack('hh' if hasattr(socket, 'SO_EXCLUSIVEADDRUSE') else 'ii', 1, 0)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, linger); sock.close()
        self.server.release.set(); self.released()
        self.assertTrue(any('client_disconnect' in line for line in self.server.logs), self.server.logs)
        self.assertFalse(any('request failed:' in line or ' 500 ' in line for line in self.server.logs))
        self.assertEqual(self.get('/api/healthy')[0], 200)
    def test_21_business_abort_not_swallowed_as_transport(self):
        self.assertEqual(self.get('/api/business-abort')[0], 500)
        self.assertTrue(any('request failed: ConnectionAbortedError' in line for line in self.server.logs))
        self.assertFalse(any('client_disconnect' in line for line in self.server.logs)); self.released()
    def test_22_late_application_error_no_second_status(self):
        code, raw = self.get('/api/after-response')
        self.released()  # Response receipt can precede the route's final logging.
        self.assertEqual(code, 200); self.assertNotIn(b'500', raw)
        self.assertTrue(any('request failed: ValueError' in line for line in self.server.logs))
        self.assertTrue(any('no second response' in line for line in self.server.logs))
    def test_23_validation_error_is_422(self):
        self.assertEqual(self.get('/api/reject')[0], 422); self.released()
    def test_24_busy_response(self):
        for _ in range(16): self.server.limiter.acquire()
        try: self.assertEqual(self.get('/api/healthy')[0], 503)
        finally:
            for _ in range(16): self.server.limiter.release()
        self.released()
    def test_25_stopping_response(self):
        self.server.stopping = True
        self.assertEqual(self.get('/api/healthy')[0], 503); self.released()
