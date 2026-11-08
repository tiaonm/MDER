# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D4 flow profile tests; no process, socket, target, DB or network access."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform.d4_flow import (
    OBSERVATIONS, FlowDependencyError, FlowResolutionError, FlowValidationError,
    compare_expectation, parse_response_json, resolve_step, validate_flow,
)


RUN_ID = "af01d777-0878-4701-bda3-341f838433e7"
SOURCE = {"ref": "unit-fixture:oracle", "sha256": "0" * 64, "locator": "test:expected-values"}
IDENTITIES = {"operator": {"scheme": "token", "credential_ref": "credential:d4-user", "roles": ["test-operator"]}}


def data_ref(key, **extra):
    return {"ref": "data", "key": key, "type": "integer", "minimum": 0, "maximum": 100000, **extra}


def response_ref(step="create", pointer="/id", **extra):
    return {"ref": "response", "step_id": step, "pointer": pointer, "type": "integer", "minimum": 1, "maximum": 2147483647, **extra}


def step(step_id="read", method="GET", path="/api/items/1/", status=200, checks=None, **extra):
    return {"step_id": step_id, "method": method, "path": path, "identity_ref": "operator",
            "expect": {"status": status, "json": [] if checks is None else checks}, "source": deepcopy(SOURCE), **extra}


def flow(*steps):
    return {"version": 1, "flow_id": "unit_flow", "steps": list(steps or [step()])}


def compile_flow(config=None, data=None, identities=None):
    return validate_flow(config or flow(), IDENTITIES if identities is None else identities, {} if data is None else data)


def consistent(body, status=200):
    return {"observation": "观察一致", "status_code": status, "json_body": body}


class D4FlowTests(unittest.TestCase):
    def test_inventory_style_three_step_flow_resolves_frozen_data_without_project_code(self):
        path = {"segments": ["/api/stock/", data_ref("stock_id"), "/"]}
        config = flow(
            step("initial", path=path, checks=[{"pointer": "/quantity", "equals": data_ref("initial")}]),
            step("count", "POST", "/api/stock/count/", 201,
                 body={"items": [{"pk": data_ref("stock_id"), "quantity": data_ref("counted")}]}),
            step("final", path=path, checks=[{"pointer": "/quantity", "equals": data_ref("counted")}]),
        )
        data = {"stock_id": 1234, "initial": 1234, "counted": 10}
        compiled = compile_flow(config, data)
        prior = {"initial": consistent(parse_response_json(b'{"quantity":1234}'))}
        resolved = resolve_step(compiled, "count", prior, data, run_id=RUN_ID)
        self.assertEqual(resolved["body"], {"items": [{"pk": 1234, "quantity": 10}]})
        prior["count"] = consistent(parse_response_json(b'{"items":[{"pk":1234,"quantity":10}]}'), status=201)
        self.assertEqual(resolve_step(compiled, "final", prior, data, run_id=RUN_ID)["path"], "/api/stock/1234/")
        self.assertEqual(compiled["identity_refs"], ["operator"])

    def test_tag_style_six_steps_capture_bounded_id_and_run_name(self):
        path = {"segments": ["/api/tags/", response_ref(), "/"]}
        name = {"concat": ["d4-", {"ref": "run_id"}], "max_length": 64}
        config = flow(
            step("create", "POST", "/api/tags/", 201, body={"name": name, "color": "#a6cee3"}),
            step("read", path=path, checks=[{"pointer": "/name", "equals": name}]),
            step("rename", "PATCH", path, 200, body={"name": {"concat": ["renamed-", {"ref": "run_id"}], "max_length": 64}}),
            step("reread", path=path), step("delete", "DELETE", path, 204), step("absent", path=path, status=404),
        )
        compiled = compile_flow(config)
        self.assertEqual(compiled["dependencies"]["absent"], ["create"])
        created = resolve_step(compiled, "create", {}, {}, run_id=RUN_ID)
        self.assertEqual(created["body"]["name"], "d4-" + RUN_ID)
        prior = {"create": consistent({"id": 42, "name": "d4-" + RUN_ID}, status=201),
                 "read": consistent({"id": 42, "name": "d4-" + RUN_ID}),
                 "rename": consistent({"id": 42, "name": "renamed-" + RUN_ID}),
                 "reread": consistent({"id": 42, "name": "renamed-" + RUN_ID})}
        self.assertEqual(resolve_step(compiled, "delete", prior, {}, run_id=RUN_ID)["path"], "/api/tags/42/")

    def test_inventory_mutation_is_blocked_without_consistent_initial_facts_even_without_reference(self):
        config = flow(step("initial", checks=[{"pointer": "/quantity", "equals": 1234}]),
                      step("count", "POST", "/api/stock/count/", 201, body={"quantity": 10}))
        compiled = compile_flow(config)
        self.assertEqual(compiled["dependencies"]["count"], [])
        facts = ({}, {"initial": {"observation": "观察不一致", "status_code": 200, "json_body": {"quantity": 999}}},
                 {"initial": consistent({"quantity": 999})}, {"initial": consistent({"quantity": 1234}, status=500)},
                 {"initial": {"observation": "观察一致"}})
        for prior in facts:
            with self.subTest(prior=prior), self.assertRaises(FlowDependencyError):
                resolve_step(compiled, "count", prior, {}, run_id=RUN_ID)

    def test_intermediate_failure_blocks_later_step_despite_successful_id_reference(self):
        config = flow(step("create"), step("middle"), step("last", query={"id": response_ref()}))
        compiled = compile_flow(config)
        for middle in (None, {"observation": "错误"}, {"observation": "未执行"}):
            prior = {"create": consistent({"id": 42})}
            if middle is not None:
                prior["middle"] = middle
            with self.subTest(middle=middle), self.assertRaises(FlowDependencyError):
                resolve_step(compiled, "last", prior, {}, run_id=RUN_ID)

    def test_raw_json_precision_cannot_turn_a_different_quantity_into_one(self):
        raw = b'{"quantity":1.0000000000000000000000001}'
        self.assertEqual(json.loads(raw)["quantity"], 1)  # Demonstrates the prohibited ordinary decoding path.
        with self.assertRaisesRegex(FlowResolutionError, "PRECISION_UNSUPPORTED"):
            parse_response_json(raw)
        for number in (b"0.10000000000000000000000001", b"1e-1000", b"1234.000000000000000000000001"):
            with self.subTest(number=number), self.assertRaisesRegex(FlowResolutionError, "PRECISION_UNSUPPORTED"):
                parse_response_json(number)

    def test_raw_json_exact_numeric_roundtrip_and_scalar_types_are_retained(self):
        body = parse_response_json(b'{"integer":1234,"decimal":0.1,"same_integer":1.000,"exponent":1e-7,"flag":true,"none":null}')
        self.assertEqual(body, {"integer": 1234, "decimal": 0.1, "same_integer": 1, "exponent": 1e-7, "flag": True, "none": None})
        self.assertIs(type(body["flag"]), bool)
        self.assertIs(type(body["integer"]), int)
        self.assertEqual(compare_expectation({"status": 200, "json": [{"pointer": "/integer", "equals": 1234}]}, 200, body, {})["observation"], "观察一致")

    def test_raw_json_duplicate_nonfinite_utf8_and_non_bytes_are_rejected(self):
        for raw in (b'{"id":1,"id":2}', b'{"a":1,"\\u0061":2}', b'{"nested":{"a":1,"a":2}}'):
            with self.subTest(raw=raw), self.assertRaisesRegex(FlowResolutionError, "DUPLICATE_KEY"):
                parse_response_json(raw)
        for raw in (b"NaN", b"Infinity", b"-Infinity"):
            with self.subTest(raw=raw), self.assertRaisesRegex(FlowResolutionError, "NONFINITE"):
                parse_response_json(raw)
        for raw in (b'"\xff"', b"\xff\xfe{}", "{}", bytearray(b"{}")):
            with self.subTest(raw=raw), self.assertRaises(FlowResolutionError):
                parse_response_json(raw)

    def test_raw_json_size_depth_nodes_strings_and_numeric_limits_are_enforced(self):
        for raw in (b" " * 65537, b"[" * 14 + b"0" + b"]" * 14, b"[" + b"0," * 4096 + b"0]",
                    b'"' + b"x" * 8193 + b'"', b"9007199254740992", b"1e99999999"):
            with self.subTest(length=len(raw)), self.assertRaises(FlowResolutionError):
                parse_response_json(raw)
        self.assertEqual(parse_response_json(b'{"text":"[[[\\\" ]]]"}'), {"text": '[[[" ]]]'})

    def test_literal_data_field_is_not_a_reference(self):
        compiled = compile_flow(flow(step("write", "POST", body={"data": {"name": "literal"}})))
        self.assertEqual(resolve_step(compiled, "write", {}, {}, run_id=RUN_ID)["body"], {"data": {"name": "literal"}})

    def test_compilation_and_resolution_do_not_mutate_input_or_share_output(self):
        config = flow(step("write", "POST", body={"items": [1]}))
        original = deepcopy(config)
        compiled = compile_flow(config)
        resolved = resolve_step(compiled, "write", {}, {}, run_id=RUN_ID)
        resolved["body"]["items"].append(2)
        self.assertEqual(config, original)
        self.assertEqual(compiled["steps"][0]["body"], {"items": [1]})

    def test_missing_or_invalid_source_is_rejected_before_request(self):
        for source in (None, {"ref": "x", "sha256": "bad", "locator": "line:1"}, {**SOURCE, "locator": ""}):
            config = flow()
            if source is None:
                del config["steps"][0]["source"]
            else:
                config["steps"][0]["source"] = source
            with self.subTest(source=source), self.assertRaises(FlowValidationError):
                compile_flow(config)

    def test_unknown_fields_cannot_introduce_scripts_retry_or_cleanup(self):
        for field in ("script", "retry", "cleanup", "url", "shell"):
            config = flow()
            config["steps"][0][field] = "anything"
            with self.subTest(field=field), self.assertRaises(FlowValidationError):
                compile_flow(config)
        with self.assertRaises(FlowValidationError):
            compile_flow({**flow(), "extra": True})

    def test_identity_must_be_registered_and_secret_values_are_rejected(self):
        with self.assertRaisesRegex(FlowValidationError, "IDENTITY_REFERENCE_MISSING"):
            compile_flow(flow({**step(), "identity_ref": "unregistered"}))
        for secret_field in ("password", "token", "username", "value"):
            identities = deepcopy(IDENTITIES)
            identities["operator"][secret_field] = "not-a-real-secret"
            with self.subTest(field=secret_field), self.assertRaises(FlowValidationError):
                compile_flow(identities=identities)
        identities = {"operator": {"scheme": "token", "credential_ref": "C:/secret.json"}}
        with self.assertRaisesRegex(FlowValidationError, "CREDENTIAL_REFERENCE_REQUIRED"):
            compile_flow(identities=identities)

    def test_data_reference_must_exist_match_type_and_be_bounded(self):
        config = flow(step(query={"pk": data_ref("pk")}))
        for data in ({}, {"pk": True}, {"pk": "1"}, {"pk": 100001}):
            with self.subTest(data=data), self.assertRaises(FlowValidationError):
                compile_flow(config, data)

    def test_bool_is_neither_integer_value_nor_integer_bound(self):
        expression = data_ref("pk", minimum=False)
        with self.assertRaisesRegex(FlowValidationError, "BOUND_INVALID"):
            compile_flow(flow(step(query={"pk": expression})), {"pk": 1})

    def test_response_reference_cannot_point_forward_to_self_or_missing_step(self):
        for target in ("later", "first", "missing"):
            config = flow(step("first", query={"id": response_ref(target)}), step("later"))
            with self.subTest(target=target), self.assertRaisesRegex(FlowValidationError, "PRIOR_REFERENCE_REQUIRED"):
                compile_flow(config)

    def test_scalar_reference_bounds_are_required(self):
        for expression in (
            {"ref": "data", "key": "pk", "type": "integer"},
            {"ref": "data", "key": "pk", "type": "string"},
            data_ref("pk", maximum=-1),
        ):
            with self.subTest(expression=expression), self.assertRaises(FlowValidationError):
                compile_flow(flow(step(query={"id": expression})), {"pk": 1})

    def test_json_pointer_escaped_object_keys_and_array_indices_are_resolved(self):
        expression = response_ref(pointer="/a~1b/~0values/0/id")
        config = flow(step("create"), step("read", query={"id": expression}))
        compiled = compile_flow(config)
        prior = {"create": consistent({"a/b": {"~values": [{"id": 7}]}})}
        self.assertEqual(resolve_step(compiled, "read", prior, {}, run_id=RUN_ID)["query"], {"id": 7})

    def test_json_pointer_malformed_escape_or_non_string_is_rejected(self):
        for pointer in ("id", "/~", "/~2", 1, True):
            config = flow(step("create"), step("read", query={"id": response_ref(pointer=pointer)}))
            with self.subTest(pointer=pointer), self.assertRaises(FlowValidationError):
                compile_flow(config)

    def test_array_leading_zero_and_negative_indices_are_not_silently_accepted(self):
        for pointer in ("/items/00", "/items/-1", "/items/-"):
            config = flow(step("create"), step("read", query={"id": response_ref(pointer=pointer)}))
            compiled = compile_flow(config)
            with self.subTest(pointer=pointer), self.assertRaisesRegex(FlowResolutionError, "POINTER_MISSING"):
                resolve_step(compiled, "read", {"create": consistent({"items": [4]})}, {}, run_id=RUN_ID)

    def test_relative_path_rejects_absolute_cross_origin_and_traversal(self):
        paths = ("https://example.invalid/api/", "//example.invalid/a", "/a/../b", "/./a", "/a/%2e%2e/b",
                 "/a/%252e%252e/b", "/a/%2fother", "/a/%5cother", "/a\\b", "/a?url=x", "/a#x",
                 "/a/%0d%0aX-Test:x", "/a\r\n", "/a/%", "/a/%ff")
        for path in paths:
            with self.subTest(path=path), self.assertRaises(FlowValidationError):
                compile_flow(flow(step(path=path)))

    def test_path_reference_is_quoted_and_dangerous_decoded_segments_are_rejected(self):
        expression = {"ref": "data", "key": "name", "type": "string", "max_length": 128}
        config = flow(step(path={"segments": ["/api/", expression, "/"]}))
        compiled = compile_flow(config, {"name": "with space"})
        self.assertEqual(resolve_step(compiled, "read", {}, {"name": "with space"}, run_id=RUN_ID)["path"], "/api/with%20space/")
        for name in ("../secret", "..", "//evil.invalid", "x\r\n", "%2e%2e"):
            with self.subTest(name=name), self.assertRaises(FlowValidationError):
                resolve_step(compile_flow(config, {"name": name}), "read", {}, {"name": name}, run_id=RUN_ID)

    def test_query_is_scalar_and_left_for_driver_urlencoding(self):
        compiled = compile_flow(flow(step(query={"name": "A&B=?"})))
        self.assertEqual(resolve_step(compiled, "read", {}, {}, run_id=RUN_ID)["query"], {"name": "A&B=?"})
        for query in ({"name": [1]}, {"name": {"nested": 1}}):
            with self.subTest(query=query), self.assertRaises(FlowValidationError):
                compile_flow(flow(step(query=query)))

    def test_concat_is_limited_to_string_data_run_id_and_literals(self):
        expression = {"concat": ["tag-", {"ref": "data", "key": "prefix", "type": "string", "max_length": 10}, {"ref": "run_id"}], "max_length": 64}
        config = flow(step("create", "POST", body={"name": expression}))
        resolved = resolve_step(compile_flow(config, {"prefix": "unit-"}), "create", {}, {"prefix": "unit-"}, run_id=RUN_ID)
        self.assertEqual(resolved["body"]["name"], "tag-unit-" + RUN_ID)
        for concat in (["x", 1], ["x", {"script": "code"}], ["x", {"ref": "run_id", "value": "injected"}]):
            bad = flow(step("create", "POST", body={"name": {"concat": concat, "max_length": 64}}))
            with self.subTest(concat=concat), self.assertRaises(FlowValidationError):
                compile_flow(bad)

    def test_concat_overflow_is_resolution_error_not_truncated_name(self):
        config = flow(step("create", "POST", body={"name": {"concat": ["tag-", {"ref": "run_id"}], "max_length": 8}}))
        with self.assertRaisesRegex(FlowResolutionError, "CONCAT_BOUND_EXCEEDED"):
            resolve_step(compile_flow(config), "create", {}, {}, run_id=RUN_ID)

    def test_run_id_must_be_canonical_uuid(self):
        compiled = compile_flow()
        for run_id in ("anything", RUN_ID.upper(), "../target", "https://example.invalid", True):
            with self.subTest(run_id=run_id), self.assertRaisesRegex(FlowResolutionError, "RUN_ID_INVALID"):
                resolve_step(compiled, "read", {}, {}, run_id=run_id)

    def test_frozen_data_cannot_change_between_steps(self):
        compiled = compile_flow(data={"quantity": 10})
        with self.assertRaisesRegex(FlowResolutionError, "FROZEN_DATA_CHANGED"):
            resolve_step(compiled, "read", {}, {"quantity": 11}, run_id=RUN_ID)

    def test_failed_missing_or_unexecuted_dependency_produces_no_request(self):
        config = flow(step("create"), step("read", query={"id": response_ref()}))
        compiled = compile_flow(config)
        for observation in (None, "观察不一致", "错误", "未执行", "passed"):
            prior = {} if observation is None else {"create": {"observation": observation, "json_body": {"id": 1}}}
            with self.subTest(observation=observation), self.assertRaises(FlowDependencyError):
                resolve_step(compiled, "read", prior, {}, run_id=RUN_ID)

    def test_reference_with_wrong_response_scalar_is_error_not_coerced(self):
        compiled = compile_flow(flow(step("create"), step("read", query={"id": response_ref()})))
        for value in (True, "7", 0, 2147483648, 10 ** 1000, {"id": 7}, [7], None):
            with self.subTest(value=value), self.assertRaises(FlowResolutionError):
                resolve_step(compiled, "read", {"create": consistent({"id": value})}, {}, run_id=RUN_ID)

    def test_delete_requires_bounded_id_from_prior_post_201_not_literal_or_read(self):
        path = {"segments": ["/api/items/", response_ref(), "/"]}
        configurations = (
            flow(step("delete", "DELETE", "/api/items/1/", 204)),
            flow(step("create"), step("delete", "DELETE", path, 204)),
            flow(step("create", "POST", status=200), step("delete", "DELETE", path, 204)),
            flow(step("create", "POST", status=201), step("delete", "DELETE", {"segments": ["/api/items/", response_ref(pointer="/other_id"), "/"]}, 204)),
        )
        for config in configurations:
            with self.subTest(config=config), self.assertRaisesRegex(FlowValidationError, "DELETE_CREATE_BINDING_REQUIRED"):
                compile_flow(config)

    def test_json_depth_and_byte_limits_fail_closed(self):
        nested = None
        for _ in range(14):
            nested = [nested]
        for data in ({"nested": nested}, {"large": ["x" * 8000] * 10}):
            with self.subTest(kind=next(iter(data))), self.assertRaisesRegex(FlowValidationError, "JSON_LIMIT"):
                compile_flow(data=data)

    def test_strings_are_literals_and_no_free_form_template_is_evaluated(self):
        config = flow(step("create", "POST", body={"name": "{{run_id}}", "calculation": "1+1"}))
        result = resolve_step(compile_flow(config), "create", {}, {}, run_id=RUN_ID)
        self.assertEqual(result["body"], {"name": "{{run_id}}", "calculation": "1+1"})

    def test_get_body_method_duplicates_and_unknown_step_are_rejected(self):
        for config in (flow(step(body={})), flow(step(method="HEAD")), flow(step(), step()), flow({**step(), "method": []})):
            with self.subTest(config=config), self.assertRaises(FlowValidationError):
                compile_flow(config)
        with self.assertRaisesRegex(FlowResolutionError, "STEP_UNKNOWN"):
            resolve_step(compile_flow(), "missing", {}, {}, run_id=RUN_ID)

    def test_step_limit_is_fixed_and_bool_is_not_version_or_status(self):
        self.assertEqual(len(compile_flow(flow(*(step("s" + str(n)) for n in range(16))))["steps"]), 16)
        for config in (flow(*(step("s" + str(n)) for n in range(17))), {**flow(), "version": True}, flow(step(status=True))):
            with self.subTest(config=config), self.assertRaises(FlowValidationError):
                compile_flow(config)

    def test_unbounded_non_finite_or_non_json_data_is_rejected(self):
        for data in ({"value": float("nan")}, {"value": float("inf")}, {"value": 2 ** 70}, {"value": object()}):
            with self.subTest(data=data), self.assertRaises(FlowValidationError):
                compile_flow(data=data)

    def test_consistency_requires_status_and_all_fields_and_has_no_pass_wording(self):
        expected = {"status": 200, "json": [{"pointer": "/quantity", "equals": 10}, {"pointer": "/initialized", "equals": True}]}
        result = compare_expectation(expected, 200, {"quantity": 10.0, "initialized": True}, {})
        self.assertEqual(result["observation"], "观察一致")
        self.assertEqual(result["issues"], [])
        self.assertEqual(len(result["checks"]), 3)
        for status, body in ((201, {"quantity": 10, "initialized": True}), (200, {"quantity": 11, "initialized": True}),
                             (200, {"quantity": 10}), (200, {"quantity": True, "initialized": True})):
            with self.subTest(status=status, body=body):
                self.assertEqual(compare_expectation(expected, status, body, {})["observation"], "观察不一致")

    def test_missing_pointer_differs_from_explicit_null_and_false_differs_from_zero(self):
        expected = {"status": 200, "json": [{"pointer": "/value", "equals": None}]}
        self.assertEqual(compare_expectation(expected, 200, {"value": None}, {})["observation"], "观察一致")
        self.assertEqual(compare_expectation(expected, 200, {}, {})["observation"], "观察不一致")
        expected["json"][0]["equals"] = False
        self.assertEqual(compare_expectation(expected, 200, {"value": 0}, {})["observation"], "观察不一致")

    def test_exists_and_absent_checks_are_explicit(self):
        expected = {"status": 200, "json": [{"pointer": "/present", "exists": True}, {"pointer": "/absent", "exists": False}]}
        self.assertEqual(compare_expectation(expected, 200, {"present": None}, {})["observation"], "观察一致")
        self.assertEqual(compare_expectation(expected, 200, {"present": None, "absent": None}, {})["observation"], "观察不一致")

    def test_duplicate_empty_conflicting_and_non_scalar_expectations_rejected(self):
        cases = ([{"pointer": "/x"}], [{"pointer": "/x", "exists": False, "equals": 1}],
                 [{"pointer": "/x", "exists": 1}], [{"pointer": "/x", "equals": []}],
                 [{"pointer": "/x", "equals": 1}, {"pointer": "/x", "equals": 1}])
        for checks in cases:
            with self.subTest(checks=checks), self.assertRaises(FlowValidationError):
                compile_flow(flow(step(checks=checks)))

    def test_direct_compare_supports_data_only_reference(self):
        expected = {"status": 200, "json": [{"pointer": "/quantity", "equals": data_ref("counted")} ]}
        self.assertEqual(compare_expectation(expected, 200, {"quantity": 10}, {"counted": 10})["observation"], "观察一致")

    def test_direct_compare_cannot_silently_turn_unresolved_run_id_into_null(self):
        expected = {"status": 200, "json": [{"pointer": "/name", "equals": {"ref": "run_id"}}]}
        result = compare_expectation(expected, 200, {"name": None}, {})
        self.assertEqual(result["observation"], "错误")
        self.assertIn("REQUIRES_RESOLUTION", result["issues"][0])

    def test_transport_absence_and_non_json_fact_are_errors_not_observation_mismatch(self):
        for status, body in ((None, None), (True, {}), (0, {}), (200, object())):
            with self.subTest(status=status):
                self.assertEqual(compare_expectation({"status": 200}, status, body, {})["observation"], "错误")

    def test_four_observation_values_are_frozen_and_not_execution_states(self):
        self.assertEqual(OBSERVATIONS, ("观察一致", "观察不一致", "错误", "未执行"))
        result = compare_expectation({"status": 404}, 404, None, {})
        self.assertEqual(result["observation"], "观察一致")
        self.assertNotIn("execution_state", result)


if __name__ == "__main__":
    unittest.main(verbosity=2)
