"""Finite metadata interpretation; original credential and archive guards remain."""
from copy import deepcopy
import json
import unittest
from unittest.mock import patch
import yaml

from verification import collect_d4_rc7_public_v2 as collect
from verification import test_d4_rc7_collector_limits as previous_tests


def document(field=None):
    return {"openapi": "3.0.3", "components": {"schemas": {"User": {"type": "object", "properties": {
        "password": field if field is not None else {"type": "string", "writeOnly": True, "format": "password", "maxLength": 128}}}}}, "paths": {}}


class OriginalArchiveLimits(previous_tests.RC7CollectorLimits):
    def setUp(self):
        change = patch.object(previous_tests, "collect", collect)
        change.start()
        self.addCleanup(change.stop)


class SchemaMetadataPolicy(unittest.TestCase):
    def issue(self, value, *, schema=True):
        return collect.public_issue(collect.encoded(value), "source.json", schema_source=schema)

    def test_known_schema_property_definition_is_not_a_literal_credential(self):
        self.assertIsNone(self.issue(document()))
        self.assertIsNotNone(self.issue(document(), schema=False))
        for marker in ("[REDACTED]", "[redacted]", "<redacted>", "***"):
            self.assertIsNone(self.issue(document({"type": "string", "example": marker})))

    def test_inline_operation_response_schema_is_a_recognized_definition_location(self):
        value = document()
        schema = value.pop("components")["schemas"]["User"]
        value["paths"] = {"/fixed/": {"get": {"responses": {"200": {"description": "fixture", "content": {"application/json": {"schema": schema}}}}}}}
        self.assertIsNone(self.issue(value))

    def test_yaml_source_uses_same_frozen_bounded_parser_and_credential_rules(self):
        raw=yaml.safe_dump(document()).encode()
        self.assertIsNone(collect.public_issue(raw,"source.yaml",schema_source=True))
        bad=yaml.safe_dump(document({"type":"string","default":"explicit-test-password"})).encode()
        self.assertIsNotNone(collect.public_issue(bad,"source.yaml",schema_source=True))
        self.assertIsNotNone(collect.public_issue(b"openapi: 3.0.3\nopenapi: 3.0.3\npaths: {}\n","source.yaml",schema_source=True))

    def test_literal_default_example_or_examples_remain_rejected(self):
        for key, value in (("default", "explicit-test-password"), ("example", "explicit-test-password"), ("examples", ["explicit-test-password"])):
            with self.subTest(key=key):
                self.assertIsNotNone(self.issue(document({"type": "string", key: value})))

    def test_nested_value_cannot_hide_inside_outer_schema_definition(self):
        value = {"type": "object", "properties": {"nested": {"type": "string", "default": "explicit-test-password"}}}
        self.assertIsNotNone(self.issue(document(value)))
        value = {"type": "object", "properties": {"nested": {"type": "string"}}}
        self.assertIsNone(self.issue(document(value)))

    def test_unknown_keyword_format_or_invalid_type_does_not_receive_exception(self):
        for field in ({"type": "string", "x-unknown": True}, {"type": "string", "format": "unknown-private"},
                      {"type": ["string"]}, {"type": "string", "maxLength": "test-value"},
                      {"type": "string", "writeOnly": "true"}, {"type": "string", "enum": ["explicit-test-password"]}):
            with self.subTest(field=field):
                self.assertIsNotNone(self.issue(document(field)))

    def test_example_or_arbitrary_json_properties_cannot_impersonate_schema_location(self):
        value = document()
        value["components"]["schemas"]["User"]["example"] = {"properties": {"password": {"type": "string"}}}
        self.assertIsNotNone(self.issue(value))
        self.assertIsNotNone(self.issue({"properties": {"password": {"type": "string"}}}))
        value = document()
        value["openapi"] = "3.1.0"
        self.assertIsNotNone(self.issue(value))

    def test_private_key_concrete_authorization_and_assignment_in_description_are_rejected(self):
        for secret in ("-----BEGIN PRIVATE KEY-----\\nexplicit-test-only", "Bearer ABCDEFGHIJKLMNOP1234", "Basic QUJDREVGR0hJSktMTU5P", "PASSWORD=explicit-test-password"):
            value = document({"type": "string", "description": secret})
            with self.subTest(secret=secret):
                self.assertIsNotNone(self.issue(value))

    def test_correct_manifest_schema_location_keeps_original_large_bytes_and_digest(self):
        raw = previous_tests.padded_json(collect.MAX_MEMBER + 100, document())
        result = collect.inspect_package(previous_tests.package(len(raw), raw=raw), "normal")
        self.assertTrue(any(row["size_bytes"] == len(raw) and row["sha256"] == collect.sha(raw) for row in result["members"]))

    def test_wrong_kind_or_task_cannot_enable_metadata_context_even_for_small_source(self):
        raw = collect.encoded(document())
        for change in ({"kind": "flow"}, {"wrong_task": True}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "nonpublic_package_member"):
                collect.inspect_package(previous_tests.package(len(raw), raw=raw, **change), "normal")


if __name__ == "__main__":
    unittest.main(verbosity=2)
