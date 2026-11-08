"""Necessary resource-publication race regressions; no Docker or native parser."""
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from tools.e2b_native_v4.common import HOME
from tools.e2b_native_v4.resource_transport_v2 import read_complete_startup
from verification.e2b_acceptance_v2.policy import Denied


class PublicationTests(unittest.TestCase):
    def setUp(self):
        location = HOME / 'repair-engineering-01/tmp'
        location.mkdir(parents=True, exist_ok=True)
        self.directory = tempfile.TemporaryDirectory(dir=location)
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name) / 'resource.json'

    def test_01_complete_object_preserves_exact_bytes(self):
        original = b'{"linux_mem_available_bytes":2147483648,"memory.max":"1073741824"}\n'
        self.path.write_bytes(original)
        value, observed = read_complete_startup(self.path, time.monotonic() + 1)
        self.assertEqual(observed, original)
        self.assertEqual(value['linux_mem_available_bytes'], 2147483648)

    def test_02_partial_publication_waits_without_worker_retry(self):
        original = b'{"linux_mem_available_bytes":2147483648}'
        self.path.write_bytes(b'')
        def publish():
            time.sleep(.03)
            self.path.write_bytes(b'{"linux_mem_available_bytes":')
            time.sleep(.03)
            self.path.write_bytes(original)
        thread = threading.Thread(target=publish)
        thread.start()
        self.addCleanup(thread.join)
        value, observed = read_complete_startup(self.path, time.monotonic() + 1)
        self.assertEqual(observed, original)
        self.assertEqual(value, json.loads(original))

    def test_03_permanent_partial_refused_at_original_deadline(self):
        self.path.write_bytes(b'{"x":')
        with self.assertRaises(Denied):
            read_complete_startup(self.path, time.monotonic() + .04)

    def test_04_scalar_and_oversize_are_not_accepted(self):
        for original in (b'[]', b'x' * 65537):
            self.path.write_bytes(original)
            with self.assertRaises(Denied):
                read_complete_startup(self.path, time.monotonic() + .1)
