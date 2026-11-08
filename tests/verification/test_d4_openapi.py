# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Pure D4 OpenAPI response-profile checks; no targets, services or network."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform.d4_openapi import (
    MAX_BYTES, MAX_DOCUMENT_BYTES, MAX_DOCUMENT_NODES, MAX_ISSUES, MAX_SCHEMA_NODES,
    OpenAPIProfileError, compare_response, compile_operation, load_openapi_document,
)


def document(schema=None, responses=None):
    return {"openapi": "3.0.3", "paths": {"/resource/{id}/": {"get": {
        "responses": responses if responses is not None else {
            "200": {"description": "response", "content": {"application/json": {"schema": schema if schema is not None else {"type": "object"}}}}
        }
    }}}}


def compile_schema(schema):
    return compile_operation(document(schema), "GET", "/resource/{id}/")


def response(schema, value, status=200):
    return compare_response(compile_schema(schema), status, json.dumps(value, ensure_ascii=False).encode("utf-8"))


class D4OpenAPITests(unittest.TestCase):
    def assertCode(self, code, function, *args, **kwargs):
        with self.assertRaises(OpenAPIProfileError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_json_and_yaml_accept_exact_3_0_3_without_mutating(self):
        original = document({"type": "object"})
        self.assertEqual(load_openapi_document(json.dumps(original).encode(), "application/json"), original)
        result = load_openapi_document(b"openapi: 3.0.3\npaths: {}\n", "application/yaml; charset=utf-8")
        self.assertEqual(result, {"openapi": "3.0.3", "paths": {}})

    def test_other_versions_and_nonobjects_are_rejected(self):
        for version in ("3.0.2", "3.0.4", "3.1.0", 3):
            with self.subTest(version=version):
                self.assertCode("OPENAPI_VERSION_UNSUPPORTED", load_openapi_document,
                                json.dumps({"openapi": version}).encode(), "application/json")
        self.assertCode("DOCUMENT_OBJECT_REQUIRED", load_openapi_document, b"[]", "application/json")

    def test_json_and_yaml_nested_duplicate_keys_are_rejected(self):
        for raw, media in ((b'{"openapi":"3.0.3","x":{"a":1,"a":2}}', "application/json"),
                           (b"openapi: 3.0.3\nx: {a: 1, a: 2}\n", "application/yaml")):
            with self.subTest(media=media):
                self.assertCode("DUPLICATE_KEY", load_openapi_document, raw, media)

    def test_yaml_executable_and_timestamp_tags_are_rejected(self):
        for raw in (b"!!python/object/apply:os.system ['anything']", b"openapi: 3.0.3\nx: !!timestamp 2026-10-22"):
            with self.subTest(raw=raw):
                self.assertCode("YAML_TAG_DENIED", load_openapi_document, raw)
        self.assertCode("NON_JSON_VALUE", load_openapi_document, b"openapi: 3.0.3\nx: 2026-10-22")

    def test_yaml_merge_and_nonstring_keys_are_rejected(self):
        self.assertCode("YAML_MERGE_DENIED", load_openapi_document, b"openapi: 3.0.3\nx: &a {name: ok}\ny: {<<: *a}\n")
        self.assertCode("NON_STRING_KEY", load_openapi_document, b"openapi: 3.0.3\nx: {200: okay}")

    def test_literal_merge_looking_property_is_data_not_yaml_merge(self):
        self.assertEqual(load_openapi_document(b'openapi: 3.0.3\nx: {"<<": data}\n')["x"]["<<"], "data")
        self.assertTrue(response({"type": "object", "properties": {"<<": {"type": "integer"}}}, {"<<": 1})["matched"])

    def test_cyclic_yaml_alias_is_rejected_and_plain_alias_is_copy_safe(self):
        self.assertCode("CYCLIC_ALIAS", load_openapi_document, b"openapi: 3.0.3\nx: &x {again: *x}\n")
        result = load_openapi_document(b"openapi: 3.0.3\nx: &x {name: okay}\ny: *x\n")
        self.assertEqual(result["x"], result["y"])

    def test_nonfinite_document_numbers_are_rejected(self):
        for raw, media in ((b'{"openapi":"3.0.3","x":NaN}', "application/json"),
                           (b'{"openapi":"3.0.3","x":1e999}', "application/json"),
                           (b"openapi: 3.0.3\nx: .inf", "application/yaml")):
            with self.subTest(raw=raw):
                self.assertCode("NONFINITE_NUMBER", load_openapi_document, raw, media)

    def test_document_float_precision_cannot_silently_change_a_bound(self):
        for raw, media in ((b'{"openapi":"3.0.3","x":1.00000000000000000001}', "application/json"),
                           (b"openapi: 3.0.3\nx: 1.00000000000000000001", "application/yaml"),
                           (b'{"openapi":"3.0.3","x":1e-999}', "application/json")):
            with self.subTest(media=media, raw=raw):
                self.assertCode("DOCUMENT_NUMBER_PRECISION_UNSUPPORTED", load_openapi_document, raw, media)

    def test_utf8_content_type_and_size_are_bounded(self):
        self.assertCode("INVALID_UTF8", load_openapi_document, b"\xff")
        self.assertCode("RAW_BYTES_REQUIRED", load_openapi_document, "openapi: 3.0.3")
        self.assertCode("DOCUMENT_MEDIA_UNSUPPORTED", load_openapi_document, b"{}", "text/html")
        self.assertCode("DOCUMENT_SIZE_LIMIT", load_openapi_document, b" " * (MAX_DOCUMENT_BYTES + 1))

    def test_json_and_yaml_depth_limits_prevent_recursive_descent_exhaustion(self):
        self.assertCode("DOCUMENT_DEPTH_LIMIT", load_openapi_document,
                        b'{"openapi":"3.0.3","x":' + b"[" * 40 + b"0" + b"]" * 40 + b"}", "application/json")
        self.assertCode("DOCUMENT_DEPTH_LIMIT", load_openapi_document,
                        b"openapi: 3.0.3\nx: " + b"[" * 40 + b"0" + b"]" * 40)

    def test_expanded_alias_graph_is_bounded_not_just_unique_nodes(self):
        raw = "openapi: 3.0.3\na0: &a0 [0, 0, 0, 0]\n"
        for index in range(1, 10):
            raw += f"a{index}: &a{index} [*a{index - 1}, *a{index - 1}, *a{index - 1}, *a{index - 1}]\n"
        self.assertCode("DOCUMENT_NODE_LIMIT", load_openapi_document, raw.encode())

    def test_compile_requires_exact_method_and_path_and_responses(self):
        for method, path, code in (("CONNECT", "/resource/{id}/", "METHOD_UNSUPPORTED"),
                                   ("GET", "https://example.invalid/", "OPERATION_PATH_INVALID"),
                                   ("GET", "/resource/{id}/?x=1", "OPERATION_PATH_INVALID"),
                                   ("POST", "/resource/{id}/", "OPERATION_NOT_FOUND")):
            with self.subTest(method=method, path=path):
                self.assertCode(code, compile_operation, document(), method, path)
        self.assertCode("RESPONSES_REQUIRED", compile_operation, document(responses={}), "GET", "/resource/{id}/")

    def test_selected_operation_closure_preflights_all_statuses(self):
        original = document(responses={
            "200": {"description": "okay", "content": {"application/json": {"schema": {"type": "string"}}}},
            "400": {"description": "unused but unsupported", "content": {"application/json": {"schema": {"type": "string", "format": "email"}}}},
        })
        self.assertCode("SCHEMA_KEYWORD_UNSUPPORTED", compile_operation, original, "GET", "/resource/{id}/")

    def test_unselected_operation_and_request_schema_are_explicitly_uncovered(self):
        original = document({"type": "string"})
        original["paths"]["/unselected/"] = {"get": {"responses": {"200": {"$ref": "https://example.invalid/no-fetch"}}}}
        original["paths"]["/resource/{id}/"]["get"]["requestBody"] = {"content": {"application/json": {"schema": {"allOf": []}}}}
        compiled = compile_operation(original, "GET", "/resource/{id}/")
        self.assertEqual(compiled["request_validation"], "not_covered")
        self.assertTrue(any("请求参数" in gap for gap in compiled["coverage_gaps"]))

    def test_local_component_reference_expands_without_input_mutation(self):
        original = document({"$ref": "#/components/schemas/Name"})
        original["components"] = {"schemas": {"Name": {"type": "string", "minLength": 2}}}
        before = copy.deepcopy(original)
        compiled = compile_operation(original, "GET", "/resource/{id}/")
        self.assertTrue(compare_response(compiled, 200, b'"good"')["matched"])
        self.assertEqual(original, before)

    def test_local_pointer_escape_is_resolved_exactly(self):
        original = document({"$ref": "#/components/schemas/~0a~1b"})
        original["components"] = {"schemas": {"~a/b": {"type": "integer"}}}
        self.assertTrue(compare_response(compile_operation(original, "GET", "/resource/{id}/"), 200, b"1")["matched"])

    def test_external_file_crossfile_and_noncomponent_refs_are_denied(self):
        for ref in ("https://example.invalid/schema", "file:///etc/passwd", "other.yaml#/components/schemas/A", "#/paths/x", "#/components/schemas/A/child", "#/components/schemas/%41"):
            with self.subTest(ref=ref):
                self.assertCode("REFERENCE_SCOPE_DENIED", compile_schema, {"$ref": ref})

    def test_dangling_cyclic_and_ref_sibling_schemas_are_denied(self):
        self.assertCode("REFERENCE_DANGLING", compile_schema, {"$ref": "#/components/schemas/Missing"})
        self.assertCode("REFERENCE_SIBLINGS_DENIED", compile_schema, {"$ref": "#/components/schemas/A", "description": "ignored by other validators"})
        original = document({"$ref": "#/components/schemas/A"})
        original["components"] = {"schemas": {"A": {"$ref": "#/components/schemas/B"}, "B": {"$ref": "#/components/schemas/A"}}}
        self.assertCode("REFERENCE_CYCLE", compile_operation, original, "GET", "/resource/{id}/")

    def test_non_schema_reference_is_not_followed(self):
        original = document(responses={"200": {"$ref": "#/components/responses/A"}})
        self.assertCode("NON_SCHEMA_REFERENCE_DENIED", compile_operation, original, "GET", "/resource/{id}/")

    def test_unsupported_schema_semantics_never_silently_pass(self):
        for keyword, value in (("format", "date-time"), ("pattern", ".*"), ("allOf", []), ("oneOf", []),
                               ("anyOf", []), ("discriminator", {"propertyName": "kind"}), ("not", {}),
                               ("uniqueItems", True), ("multipleOf", 2), ("x-custom", "unknown")):
            with self.subTest(keyword=keyword):
                self.assertCode("SCHEMA_KEYWORD_UNSUPPORTED", compile_schema, {"type": "string", keyword: value})

    def test_schema_types_and_keyword_value_shapes_are_checked(self):
        for schema, code in (({"type": ["string", "null"]}, "SCHEMA_TYPE_UNSUPPORTED"),
                             ({"type": None}, "SCHEMA_TYPE_UNSUPPORTED"),
                             ({"type": "null"}, "SCHEMA_TYPE_UNSUPPORTED"),
                             ({"nullable": True}, "NULLABLE_REQUIRES_TYPE"),
                             ({"type": "object", "required": ["a", "a"]}, "REQUIRED_STRING_LIST"),
                             ({"type": "array"}, "ARRAY_ITEMS_REQUIRED"),
                             ({"type": "string", "minLength": True}, "SCHEMA_KEYWORD_VALUE"),
                             ({"properties": {}}, "SCHEMA_TYPE_REQUIRED_FOR_KEYWORD"),
                             ({"type": "number", "exclusiveMinimum": True}, "EXCLUSIVE_BOUND_MISSING")):
            with self.subTest(schema=schema):
                self.assertCode(code, compile_schema, schema)

    def test_schema_node_and_expanded_reference_depth_limits(self):
        oversized = {"type": "object", "properties": {str(index): {"type": "string"} for index in range(MAX_SCHEMA_NODES)}}
        self.assertCode("SCHEMA_NODE_LIMIT", compile_schema, oversized)
        original = document({"$ref": "#/components/schemas/A0"})
        original["components"] = {"schemas": {f"A{index}": {"$ref": f"#/components/schemas/A{index + 1}"} for index in range(35)}}
        original["components"]["schemas"]["A35"] = {"type": "string"}
        self.assertCode("SCHEMA_DEPTH_LIMIT", compile_operation, original, "GET", "/resource/{id}/")

    def test_explicit_empty_additional_schema_counts_toward_schema_budget(self):
        compiled = compile_schema({"type": "object", "additionalProperties": {}})
        self.assertEqual(compiled["schema_nodes"], 2)

    def test_six_types_and_boolean_numeric_distinction(self):
        examples = (("object", {}), ("array", []), ("string", "x"), ("integer", 1), ("number", 1.2), ("boolean", True))
        for typename, value in examples:
            with self.subTest(typename=typename):
                schema = {"type": typename, **({"items": {}} if typename == "array" else {})}
                self.assertTrue(response(schema, value)["matched"])
        self.assertFalse(response({"type": "integer"}, True)["matched"])
        self.assertFalse(response({"type": "number"}, False)["matched"])
        self.assertFalse(response({"type": "boolean"}, 1)["matched"])

    def test_mathematical_integers_accept_trailing_zero_and_exponent_without_rounding(self):
        compiled = compile_schema({"type": "integer"})
        for raw in (b"1", b"1.0", b"1e0", b"100000000000000000000000000000000000001.0"):
            with self.subTest(raw=raw):
                self.assertTrue(compare_response(compiled, 200, raw)["matched"])
        for raw in (b"1.2", b"1.000000000000000000000001", b"true"):
            with self.subTest(raw=raw):
                self.assertFalse(compare_response(compiled, 200, raw)["matched"])

    def test_required_nested_properties_and_pointer_paths(self):
        schema = {"type": "object", "properties": {"a/b": {"type": "array", "items": {"type": "object", "properties": {"~x": {"type": "integer"}}, "required": ["~x"]}}}, "required": ["a/b"]}
        result = response(schema, {"a/b": [{}]})
        self.assertEqual(result["issues"][0]["path"], "/a~1b/0/~0x")
        self.assertFalse(response(schema, {})["matched"])

    def test_additional_properties_defaults_true_empty_schema_is_supported(self):
        for extra in (None, True, {}):
            with self.subTest(extra=extra):
                schema = {"type": "object", "properties": {"known": {"type": "integer"}}}
                if extra is not None:
                    schema["additionalProperties"] = extra
                self.assertTrue(response(schema, {"known": 1, "extra": [None]})["matched"])
        self.assertFalse(response({"type": "object", "additionalProperties": False}, {"x": 1})["matched"])
        self.assertCode("ADDITIONAL_PROPERTIES_SCHEMA_UNSUPPORTED", compile_schema, {"type": "object", "additionalProperties": {"type": "string"}})

    def test_nullable_and_enum_constraints_apply_independently(self):
        self.assertTrue(response({"type": "integer", "nullable": True}, None)["matched"])
        self.assertFalse(response({"type": "integer", "nullable": True, "enum": [1]}, None)["matched"])
        self.assertTrue(response({"type": "integer", "nullable": True, "enum": [1, None]}, None)["matched"])
        self.assertFalse(response({"type": "integer", "enum": [None]}, None)["matched"])

    def test_enum_scalar_types_and_duplicate_numeric_values(self):
        self.assertFalse(response({"type": "boolean", "enum": [1]}, True)["matched"])
        self.assertCode("ENUM_DUPLICATE_VALUE", compile_schema, {"type": "number", "enum": [1, 1.0]})
        self.assertCode("SCALAR_ENUM_REQUIRED", compile_schema, {"type": "object", "enum": [{}]})
        compile_schema({"type": "boolean", "enum": [True, 1]})

    def test_response_required_retains_readonly_and_relaxes_writeonly(self):
        schema = {"type": "object", "properties": {"id": {"type": "integer", "readOnly": True}, "password": {"type": "string", "writeOnly": True}}, "required": ["id", "password"]}
        self.assertTrue(response(schema, {"id": 1})["matched"])
        self.assertFalse(response(schema, {})["matched"])
        self.assertFalse(response(schema, {"id": 1, "password": 7})["matched"])
        self.assertTrue(response(schema, {"id": 1, "password": "observed"})["matched"])
        self.assertCode("READ_WRITE_ONLY_CONFLICT", compile_schema, {"type": "string", "readOnly": True, "writeOnly": True})

    def test_explicit_annotations_do_not_supply_missing_defaults(self):
        schema = {"type": "object", "properties": {"name": {"type": "string", "default": "not inserted", "title": "Name", "description": "name", "example": "example", "deprecated": False}}, "required": ["name"]}
        value = {}
        self.assertFalse(response(schema, value)["matched"])
        self.assertEqual(value, {})

    def test_numeric_minimum_maximum_and_exclusive_bounds(self):
        schema = {"type": "number", "minimum": 0.1, "maximum": 1.1, "exclusiveMinimum": True}
        self.assertFalse(response(schema, 0.1)["matched"])
        self.assertTrue(response(schema, 0.2)["matched"])
        self.assertTrue(response(schema, 1.1)["matched"])
        self.assertFalse(response(schema, 1.2)["matched"])
        self.assertFalse(response({"type": "number", "maximum": 1, "exclusiveMaximum": True}, 1)["matched"])

    def test_unicode_string_and_array_object_count_bounds(self):
        self.assertTrue(response({"type": "string", "minLength": 2, "maxLength": 2}, "中文")["matched"])
        self.assertFalse(response({"type": "string", "maxLength": 1}, "中文")["matched"])
        self.assertFalse(response({"type": "array", "items": {"type": "integer"}, "minItems": 2}, [1])["matched"])
        self.assertFalse(response({"type": "object", "maxProperties": 1}, {"a": 1, "b": 2})["matched"])

    def test_exact_status_beats_range_beats_default(self):
        original = document(responses={
            "201": {"description": "exact", "content": {"application/json": {"schema": {"type": "integer"}}}},
            "2XX": {"description": "range", "content": {"application/json": {"schema": {"type": "string"}}}},
            "default": {"description": "fallback", "content": {"application/json": {"schema": {"type": "boolean"}}}},
        })
        compiled = compile_operation(original, "GET", "/resource/{id}/")
        for status, body, selector in ((201, b"1", "201"), (202, b'"text"', "2XX"), (500, b"true", "default")):
            with self.subTest(status=status):
                result = compare_response(compiled, status, body)
                self.assertTrue(result["matched"])
                self.assertEqual(result["status_selector"], selector)

    def test_undeclared_status_is_mismatch_not_executor_error(self):
        result = compare_response(compile_schema({"type": "string"}), 500, b'"x"')
        self.assertEqual(result["observation"], "观察不一致")
        self.assertEqual(result["issues"][0]["code"], "STATUS_NOT_DECLARED")

    def test_no_content_is_status_only_with_explicit_gap(self):
        compiled = compile_operation(document(responses={"204": {"description": "no content declared"}}), "GET", "/resource/{id}/")
        result = compare_response(compiled, 204, b"not interpreted")
        self.assertTrue(result["matched"])
        self.assertFalse(result["body_checked"])
        self.assertTrue(any("正文未覆盖" in gap for gap in result["coverage_gaps"]))

    def test_media_matching_is_explicit_and_parameter_normalized(self):
        compiled = compile_schema({"type": "integer"})
        self.assertTrue(compare_response(compiled, 200, b"1", "Application/JSON; charset=UTF-8")["matched"])
        self.assertFalse(compare_response(compiled, 200, b"1", "text/html")["matched"])
        original = document(responses={"200": {"description": "json extension", "content": {"application/problem+json": {"schema": {"type": "object"}}}}})
        self.assertTrue(compare_response(compile_operation(original, "GET", "/resource/{id}/"), 200, b"{}", "application/problem+json")["matched"])
        original["paths"]["/resource/{id}/"]["get"]["responses"]["200"]["content"]["text/plain"] = {"schema": {"type": "string"}}
        self.assertCode("RESPONSE_MEDIA_UNSUPPORTED", compile_operation, original, "GET", "/resource/{id}/")

    def test_bad_response_json_duplicate_nonfinite_encoding_are_mismatches(self):
        compiled = compile_schema({"type": "object"})
        for raw in (b"not-json", b"", b"\xff", b'{"x":1,"x":2}', b'{"x":NaN}'):
            with self.subTest(raw=raw):
                result = compare_response(compiled, 200, raw)
                self.assertEqual(result["observation"], "观察不一致")
                self.assertEqual(result["issues"][0]["code"], "RESPONSE_JSON_INVALID")

    def test_decimal_response_extremes_do_not_raise_or_round_integer_observations(self):
        compiled = compile_schema({"type": "integer"})
        self.assertTrue(compare_response(compiled, 200, b"1e999")["matched"])
        self.assertFalse(compare_response(compiled, 200, b"1e-999")["matched"])
        result = compare_response(compiled, 200, b"1e99999999999999999999999999999999999999999")
        self.assertEqual(result["issues"][0]["code"], "RESPONSE_JSON_INVALID")

    def test_response_size_and_depth_are_bounded(self):
        compiled = compile_schema({})
        self.assertEqual(compare_response(compiled, 200, b" " * (MAX_BYTES + 1))["issues"][0]["code"], "RESPONSE_SIZE_LIMIT")
        self.assertEqual(compare_response(compiled, 200, b"[" * 40 + b"0" + b"]" * 40)["issues"][0]["code"], "RESPONSE_JSON_INVALID")

    def test_empty_and_shape_only_schemas_never_claim_field_coverage(self):
        for schema in ({}, {"type": "object"}):
            with self.subTest(schema=schema):
                result = response(schema, {"any": "value"})
                self.assertTrue(result["matched"])
                self.assertTrue(any("未声明" in gap for gap in result["coverage_gaps"]))

    def test_diagnostics_are_bounded_and_do_not_echo_response_secrets(self):
        compiled = compile_schema({"type": "object", "additionalProperties": False})
        result = compare_response(compiled, 200, json.dumps({str(index): "secret-value" for index in range(MAX_ISSUES + 2)}).encode())
        self.assertEqual(len(result["issues"]), MAX_ISSUES)
        self.assertTrue(result["issues_truncated"])
        self.assertNotIn("secret-value", json.dumps(result))

    def test_compile_and_comparison_output_is_json_compatible_and_immutable(self):
        original = document({"type": "object", "properties": {"x": {"type": "number"}}, "required": ["x"]})
        before = copy.deepcopy(original)
        compiled = compile_operation(original, "get", "/resource/{id}/")
        frozen = copy.deepcopy(compiled)
        result = compare_response(compiled, 200, b'{"x":1.25}')
        json.dumps(compiled, allow_nan=False)
        json.dumps(result, allow_nan=False)
        self.assertEqual(original, before)
        self.assertEqual(compiled, frozen)

    def test_invalid_comparison_arguments_are_profile_errors(self):
        compiled = compile_schema({"type": "string"})
        self.assertCode("COMPILED_PROFILE_INVALID", compare_response, {}, 200, b"{}")
        for status, raw in ((True, b"1"), (99, b"1"), (200, "string")):
            with self.subTest(status=status):
                self.assertCode("RESPONSE_ARGUMENT_INVALID", compare_response, compiled, status, raw)


if __name__ == "__main__":
    unittest.main(verbosity=2)
