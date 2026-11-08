"""D69 bytes: eight authored methods; not executed during authoring."""

from .support import *


class ByteTests(ContractTest):

    def test_b281_literal_positive12(self):
        metadata=json.loads((FIXTURES/"vectors.json").read_bytes());raw=(FIXTURES/"wire-positive.jsonl").read_bytes()
        self.assertEqual(len(metadata["positive"]),12)
        for item in metadata["positive"]:
            data=raw[item["offset"]:item["offset"]+item["bytes"]]
            self.assertEqual(sha(data),item["sha256"]);self.assertTrue(data.endswith(b"\n"))
            record=ep.decode(item["schema_id"],data[:-1]);self.assertEqual(record.schema_id,item["schema_id"])

    def test_b282_literal_negative24(self):
        metadata=json.loads((FIXTURES/"vectors.json").read_bytes());raw=(FIXTURES/"wire-negative.bin").read_bytes()
        self.assertEqual(len(metadata["negative"]),24)
        for item in metadata["negative"]:
            data=raw[item["offset"]:item["offset"]+item["bytes"]];self.assertEqual(sha(data),item["sha256"])
            self.rejects(item["expected_code"],lambda d=data,s=item["schema_id"]:ep.decode(s,d))

    def test_b283_unicode_and_number_atoms(self):
        value=clean_value();text="é";value["constants"]=ss([{"kind":"string","utf8_bytes":2,"sha256":sha(text.encode("utf-8")),"text":text},{"kind":"number","value":{"kind":"integer","decimal":str(2**100)}},{"kind":"number","value":{"kind":"float64","bits":"8000000000000000"}}])
        record=ep.decode(value["schema"],literal(value));self.assertEqual(record.as_dict(),value)
        self.assertNotIn(b"\\u00e9",literal(value))

    def test_b284_unknown_schema_remote_ref(self):
        value=clean_value()
        self.rejects("B2_VERSION_UNSUPPORTED",lambda:ep.validate("se.unknown/1",value))
        from engine_protocol.semantic.schema_registry import _node
        self.rejects("B2_VERSION_UNSUPPORTED",lambda:_node({"$ref":"https://invalid.example/schema"},{},{},"$"))

    def test_b285_no_json_float_nan_duplicate(self):
        for raw in (b'{"x":1.0}',b'{"x":NaN}',b'{"x":1,"x":2}'):
            self.rejects("B2_SCHEMA_INVALID",lambda d=raw:ep.decode("se.semantic_value/1",d))
        value=clean_value();value["constants"]=[{"kind":"number","value":{"kind":"float64","bits":"7ff8000000000000"}}]
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.validate(value["schema"],value))

    def test_b286_fixture_bytes_not_subject_golden(self):
        from unittest.mock import patch
        metadata=json.loads((FIXTURES/"vectors.json").read_bytes());raw=(FIXTURES/"wire-positive.jsonl").read_bytes()
        self.assertEqual(metadata["source"],"D68 contract; independent author serializer; never subject-generated")
        with patch("engine_protocol.semantic.records.canonical",side_effect=AssertionError("subject serializer forbidden for golden")):
            for item in metadata["positive"]:
                data=raw[item["offset"]:item["offset"]+item["bytes"]]
                self.assertEqual(literal(json.loads(data)),data[:-1])

    def test_b287_jsonl_page_exact(self):
        rows=tuple(sorted([fact("unit",0),fact("unit",1)],key=lambda x:x["id"]))
        expected=b"".join(literal(x)+b"\n" for x in rows)
        self.assertEqual(ep.encode_page(rows),expected)
        self.assertNotIn(b"\r",expected);self.assertEqual(expected.count(b"\n"),2)

    def test_b288_manifest_inventory_self_exclusion(self):
        c=nominal();admit(c);self.assertNotEqual(dh(c["manifest"]),dh(c["inventory"]))
        self.assertEqual(c["manifest"]["source_inventory_ref"],old_object(c["inventory"],"source_inventory"))
        value=copy.deepcopy(c["manifest"]);value["self_digest"]="0"*64
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.validate(value["schema"],value))
