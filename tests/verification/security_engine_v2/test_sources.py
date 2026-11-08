"""Twenty source/identity methods, authored only. No module-level test invocation."""

import unittest

import engine_protocol as ep
from security_engine.boundary import admit
from security_engine.frontends.base import Options
from security_engine.frontends.python import PythonFrontend
from security_engine.limits import Budget, Limits
from security_engine.source import SourceReader, prepare
from . import support as h


class SourceTests(unittest.TestCase):
    def test_s01_utf8_lf(self):
        src, _ = h.source("S01")
        want = h.expectation("S01")
        span = src.span(want["start"], want["end"])
        self.assertEqual((span["start_line"], span["start_column_byte"]), (want["start_line"], want["column"]))
        self.assertEqual(src.raw[span["start_byte"]:span["end_byte"]], b"total")

    def test_s02_bom_crlf_unicode(self):
        src, _ = h.source("S02")
        want = h.expectation("S02")
        for view, key in [((0, 3), "name_raw"), ((7, 11), "emoji_raw"), ((13, 14), "x_raw")]:
            row = src.span(*view)
            self.assertEqual([row["start_byte"], row["end_byte"]], want[key])
        self.assertEqual(src.anchor(len(src.data))["offset"], want["eof"])
        self.assertTrue(src.raw.startswith(b"\xef\xbb\xbf"))

    def test_s03_empty_file(self):
        src, _ = h.source("S03")
        self.assertEqual(src.raw, b"")
        self.assertEqual(src.anchor(0)["offset"], h.expectation("S03")["eof"])
        with self.assertRaises(ep.ProtocolError) as caught:
            src.span(0, 0)
        self.assertEqual(caught.exception.code.value, "POSITION_INVALID")

    def test_s04_invalid_utf8(self):
        with self.assertRaises(ep.ProtocolError) as caught:
            h.source("S04")
        self.assertEqual(caught.exception.code.value, h.expectation("S04")["error"])

    def test_s05_declared_non_utf8(self):
        with self.assertRaises(ep.ProtocolError) as caught:
            h.source("S05")
        self.assertEqual(caught.exception.code.value, h.expectation("S05")["error"])

    def test_s06_bare_cr(self):
        with self.assertRaises(ep.ProtocolError) as caught:
            h.source("S06")
        self.assertEqual(caught.exception.code.value, h.expectation("S06")["error"])

    def test_s07_sha_drift(self):
        c = h.engineering("S07")
        raw = bytes.fromhex(h.case("S07")["options"]["replacement_hex"])
        with self.assertRaises(ep.ProtocolError) as caught:
            prepare(c.values["manifest"], "main.py", raw, Budget())
        self.assertEqual(caught.exception.code.value, h.expectation("S07")["error"])

    def test_s08_size_drift(self):
        c = h.engineering("S08")
        file = c.values["manifest"]["files"][0]
        file["bytes"] += 1
        file["content_ref"]["bytes"] += 1
        with self.assertRaises(ep.ProtocolError) as caught:
            prepare(c.values["manifest"], "main.py", c.files["main.py"], Budget())
        self.assertEqual(caught.exception.code.value, h.expectation("S08")["error"])

    def test_s09_per_file_limit(self):
        with self.assertRaises(ep.ProtocolError) as caught:
            h.source("S09", budget=Budget(Limits(**h.case("S09")["options"]["limits"])))
        self.assertEqual(caught.exception.code.value, h.expectation("S09")["error"])

    def test_s10_total_bytes_limit(self):
        c = h.engineering("S10")
        budget = Budget(Limits(**h.case("S10")["options"]["limits"]))
        prepare(c.values["manifest"], "a.py", c.files["a.py"], budget)
        with self.assertRaises(ep.ProtocolError) as caught:
            prepare(c.values["manifest"], "b.py", c.files["b.py"], budget)
        self.assertEqual(caught.exception.code.value, h.expectation("S10")["error"])

    def test_s11_file_count_limit(self):
        c = h.engineering("S11")
        budget = Budget(Limits(**h.case("S11")["options"]["limits"]))
        prepare(c.values["manifest"], "a.py", c.files["a.py"], budget)
        with self.assertRaises(ep.ProtocolError) as caught:
            prepare(c.values["manifest"], "b.py", c.files["b.py"], budget)
        self.assertEqual(caught.exception.code.value, h.expectation("S11")["error"])

    def test_s12_path_escape(self):
        c = h.engineering("S12")
        with self.assertRaises(ep.ProtocolError) as caught:
            admit(c.raw(), c.launch())
        self.assertEqual(caught.exception.code.value, h.expectation("S12")["error"])
        self.assertEqual(c.reads, [])

    def test_s13_case_collision(self):
        c = h.engineering("S13")
        with self.assertRaises(ep.ProtocolError) as caught:
            admit(c.raw(), c.launch())
        self.assertEqual(caught.exception.code.value, h.expectation("S13")["error"])

    def test_s14_nfc_collision(self):
        c = h.engineering("S14")
        with self.assertRaises(ep.ProtocolError) as caught:
            admit(c.raw(), c.launch())
        self.assertEqual(caught.exception.code.value, h.expectation("S14")["error"])

    def test_s15_split_scalar(self):
        src, _ = h.source("S15")
        with self.assertRaises(ep.ProtocolError) as caught:
            src.span(*h.case("S15")["options"]["view_range"])
        self.assertEqual(caught.exception.code.value, h.expectation("S15")["error"])

    def test_s16_split_crlf(self):
        src, _ = h.source("S16")
        with self.assertRaises(ep.ProtocolError) as caught:
            src.prepared.point(h.case("S16")["options"]["raw_point"])
        self.assertEqual(caught.exception.code.value, h.expectation("S16")["error"])

    def test_s17_eof_anchor(self):
        src, _ = h.source("S17")
        value = src.anchor(len(src.data))
        want = h.expectation("S17")
        self.assertEqual((value["offset"], value["line"], value["column_byte"]),
                         (want["offset"], want["line"], want["column"]))
        self.assertNotIn("start_byte", value)

    def test_s18_readonly_reader(self):
        c = h.engineering("S18")
        reader = SourceReader(c.values["job"], c.values["manifest"], c.context().read, c.source_reader, Budget())
        self.assertEqual(reader.read("main.py").raw, c.files["main.py"])
        with self.assertRaises(ep.ProtocolError):
            reader.read("not-in-manifest.py")
        self.assertEqual(len(c.reads), h.expectation("S18")["source_reads"])

    def test_s19_root_purity(self):
        # If user text were executed, its explicit RuntimeError would fail this method.
        src, _ = h.source("S19")
        unit = PythonFrontend().parse(src, Budget(), Options())
        self.assertEqual(unit.parse_state, h.expectation("S19")["parse_state"])
        self.assertIn(b"must not execute", src.raw)

    def test_s20_missing_input(self):
        c = h.engineering("S20")
        def absent(_reference, _limit):
            raise KeyError("fixture input absent")
        reader = SourceReader(c.values["job"], c.values["manifest"], c.context().read, absent, Budget())
        with self.assertRaises(ep.ProtocolError) as caught:
            reader.read("main.py")
        self.assertEqual(caught.exception.code.value, h.expectation("S20")["error"])
