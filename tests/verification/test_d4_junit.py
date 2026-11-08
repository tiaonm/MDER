# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""In-memory D4 JUnit negatives, not claims about real upstream pytest runs."""
from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "platform/src"))
from quality_platform.d4_junit import JUnitInputError, observe_pytest, parse_junit_xml


def xml(*records: str, attributes: str = 'name="pytest" tests="1" failures="0" errors="0" skipped="0" time="0.1"') -> bytes:
    return ('<?xml version="1.0" encoding="utf-8"?><testsuites><testsuite '
            + attributes + '>' + ''.join(records) + '</testsuite></testsuites>').encode("utf-8")


PASS = '<testcase name="test_ok" classname="suite" time="0.01" />'
FAIL = '<testcase name="test_broken" classname="suite"><failure type="KeyError" message="missing">traceback</failure></testcase>'
ERROR = '<testcase name="test_broken" classname="suite"><error message="teardown failed">cleanup traceback</error></testcase>'
SKIP = '<testcase name="test_skip"><skipped type="pytest.skip" message="not available" /></testcase>'
XFAIL = '<testcase name="test_expected"><skipped type="pytest.xfail" message="known issue" /></testcase>'


class D4JUnitTests(unittest.TestCase):
    def assert_rejected(self, raw, code):
        with self.assertRaises(JUnitInputError) as caught:
            parse_junit_xml(raw)
        self.assertEqual(caught.exception.code, code)

    def test_utf8_observations_and_raw_digest_are_json_serializable(self):
        raw = xml(PASS.replace('test_ok', '测试_库存'))
        result = parse_junit_xml(raw)
        self.assertEqual(result["records"][0]["name"], "测试_库存")
        self.assertEqual(result["counts"], dict(records=1, passed=1, failed=0, errors=0, skipped=0, xfail=0))
        self.assertEqual(len(result["xml_sha256"]), 64)
        json.dumps(result, allow_nan=False)

    def test_normal_exit_with_success_and_some_skips_is_observation_only(self):
        result = observe_pytest(0, xml(PASS, SKIP))
        self.assertEqual((result["observation"], result["tool_status"]), ("观察一致", "observed_consistent"))
        self.assertFalse(result["executor_error"])
        self.assertNotIn("execution_state", result)
        self.assertTrue(any("质量" in item for item in result["limitations"]))

    def test_call_failure_is_not_assumed_assertion_or_executor_failure(self):
        result = observe_pytest(1, xml(FAIL))
        self.assertEqual(result["observation"], "观察不一致")
        self.assertEqual(result["junit"]["records"][0]["detail"]["attributes"]["type"], "KeyError")
        self.assertFalse(result["executor_error"])

    def test_same_identity_call_failure_and_teardown_error_are_separate_records(self):
        result = observe_pytest(1, xml(FAIL, ERROR, attributes='tests="1" failures="1" errors="1"'))
        self.assertEqual(result["junit"]["counts"]["records"], 2)
        self.assertEqual(result["junit"]["counts"]["failed"], 1)
        self.assertEqual(result["junit"]["counts"]["errors"], 1)
        self.assertEqual(result["tool_status"], "test_errors")
        self.assertEqual(result["observation"], "错误")
        self.assertFalse(result["executor_error"])

    def test_suite_statistics_never_replace_recorded_counts(self):
        result = parse_junit_xml(xml(PASS, attributes='name="pytest" tests="999" failures="55" errors="44" skipped="33"'))
        self.assertEqual(result["counts"]["records"], 1)
        self.assertEqual(result["counts"]["failed"], 0)
        self.assertEqual(result["declared_statistics"][1]["values"]["failures"], 55)

    def test_nonzero_declared_outcome_without_record_vetoes_exit_zero_consistency(self):
        # Source-shaped, in-memory stimuli, not captured upstream pytest output:
        # pytest 8.4.2/9.1.1 _NodeReporter.append increments outcome tag stats;
        # pytest_sessionfinish writes failure/error/skipped directly. Full
        # count reconciliation awaits real frozen-version XML evidence.
        for field in ("failures", "errors", "skipped"):
            raw = xml(PASS, attributes=f'tests="2" {field}="1"')
            with self.subTest(field=field):
                result = observe_pytest(0, raw)
                self.assertEqual(result["observation"], "错误")
                self.assertEqual(result["tool_status"], "contradictory_xml_statistics")
                self.assertFalse(result["executor_error"])
                self.assertEqual(result["junit"]["counts"]["passed"], 1)
                self.assertEqual(result["junit"]["declared_statistics"][1]["values"][field], 1)
                self.assertEqual(result["diagnostics"][0]["code"], "JUNIT_DECLARED_OUTCOME_WITHOUT_RECORD")
                self.assertEqual(result["diagnostics"][0]["field"], field)

    def test_document_claim_cannot_be_hidden_by_empty_or_different_suites(self):
        raw = b'<testsuites failures="1"><testsuite name="empty"/><testsuite><testcase name="surviving"/></testsuite></testsuites>'
        result = observe_pytest(0, raw)
        self.assertEqual(result["observation"], "错误")
        self.assertEqual(result["diagnostics"][0]["scope"], "document")
        raw = b'<testsuites><testsuite failures="1"/><testsuite><testcase name="failed"><failure/></testcase></testsuite></testsuites>'
        result = parse_junit_xml(raw)
        self.assertEqual(result["diagnostics"][0]["scope"], "suite")
        self.assertEqual(result["diagnostics"][0]["suite_index"], 0)

    def test_count_guard_preserves_multiphase_records_and_does_not_invent_complete_reconciliation(self):
        result = observe_pytest(1, xml(FAIL, ERROR, attributes='tests="1" failures="1" errors="1" skipped="0"'))
        self.assertEqual(result["junit"]["counts"]["records"], 2)
        self.assertEqual(result["junit"]["diagnostics"], [])
        self.assertEqual(result["tool_status"], "test_errors")
        # Existing outcome records prove presence, not all declared counts.
        result = parse_junit_xml(xml(SKIP, attributes='tests="999" skipped="2"'))
        self.assertEqual(result["diagnostics"], [])
        self.assertEqual(result["counts"]["skipped"], 1)

    def test_skip_and_explicit_xfail_are_preserved_without_claiming_success(self):
        result = observe_pytest(0, xml(SKIP, XFAIL))
        self.assertEqual((result["observation"], result["tool_status"]), ("未执行", "all_skipped"))
        self.assertEqual(result["junit"]["counts"]["skipped"], 2)
        self.assertEqual(result["junit"]["counts"]["xfail"], 1)
        self.assertEqual([r["skip_kind"] for r in result["junit"]["records"]], ["skip", "xfail"])

    def test_missing_empty_damaged_or_zero_xml_never_becomes_success(self):
        for raw, code in ((None, "JUNIT_MISSING"), (b"", "JUNIT_EMPTY_XML"), (b"<testsuites>", "JUNIT_INVALID_XML")):
            with self.subTest(code=code):
                result = observe_pytest(0, raw)
                self.assertEqual(result["observation"], "错误")
                self.assertEqual(result["collection_error"]["code"], code)
        result = observe_pytest(0, xml())
        self.assertEqual((result["observation"], result["tool_status"]), ("错误", "zero_records"))

    def test_exit_five_is_no_tests_only_with_empty_valid_xml(self):
        result = observe_pytest(5, xml())
        self.assertEqual((result["observation"], result["tool_status"]), ("未执行", "no_tests"))
        self.assertEqual(observe_pytest(5, xml(PASS))["tool_status"], "contradictory_exit_xml")
        self.assertEqual(observe_pytest(5, None)["collection_error"]["code"], "JUNIT_MISSING")

    def test_exit_zero_with_failure_or_exit_one_without_failure_is_contradictory(self):
        for code, raw in ((0, xml(FAIL)), (0, xml(ERROR)), (1, xml(PASS)), (1, xml(SKIP))):
            with self.subTest(code=code, raw=raw):
                result = observe_pytest(code, raw)
                self.assertEqual((result["observation"], result["tool_status"]), ("错误", "contradictory_exit_xml"))

    def test_interruption_internal_and_usage_errors_keep_prior_xml_facts(self):
        for code, status in ((2, "interrupted"), (3, "internal_error"), (4, "usage_error")):
            with self.subTest(code=code):
                result = observe_pytest(code, xml(PASS, FAIL))
                self.assertEqual((result["observation"], result["tool_status"]), ("错误", status))
                self.assertEqual(result["junit"]["counts"]["records"], 2)
                self.assertFalse(result["executor_error"])

    def test_timeout_or_start_error_is_distinct_and_preserves_partial_xml(self):
        result = observe_pytest(-9, xml(PASS), exit_reason="timeout")
        self.assertTrue(result["executor_error"])
        self.assertEqual(result["tool_status"], "process_error")
        self.assertEqual(result["junit"]["counts"]["passed"], 1)
        failed_start = observe_pytest(None, None, exit_reason="start_error")
        self.assertTrue(failed_start["executor_error"])
        self.assertEqual(failed_start["collection_error"]["code"], "JUNIT_MISSING")

    def test_unsupported_or_signal_exit_cannot_look_like_success(self):
        for code in (-9, 6, 255):
            with self.subTest(code=code):
                result = observe_pytest(code, xml(PASS))
                self.assertEqual((result["observation"], result["tool_status"]), ("错误", "unsupported_exit"))
                self.assertEqual(result["executor_error"], code < 0)

    def test_dtd_internal_and_external_entities_are_rejected_by_parser_events(self):
        for prefix in ('<!DOCTYPE testsuites [<!ENTITY x "payload">]>',
                       '<!DOCTYPE testsuites SYSTEM "file:///private/key">',
                       '<!DOCTYPE testsuites [<!ENTITY x SYSTEM "https://example.invalid/key">]>'):
            with self.subTest(prefix=prefix):
                self.assert_rejected((prefix + '<testsuites/>').encode(), "JUNIT_DTD_FORBIDDEN")

    def test_cdata_containing_dtd_like_text_and_builtin_entities_are_plain_text(self):
        result = parse_junit_xml(xml('<testcase name="literal"><system-out><![CDATA[<!DOCTYPE fake [<!ENTITY x "yes">]>]]></system-out>'
                                    '<system-err>&lt;error&gt; &amp; text</system-err></testcase>'))
        self.assertEqual(result["records"][0]["output"][0]["text"], '<!DOCTYPE fake [<!ENTITY x "yes">]>')
        self.assertEqual(result["records"][0]["output"][1]["text"], '<error> & text')

    def test_non_utf8_encoding_declaration_and_utf16_autodetection_are_rejected(self):
        self.assert_rejected(b'<testsuite name="\xff"/>', "JUNIT_INVALID_UTF8")
        self.assert_rejected(b'<?xml version="1.0" encoding="ISO-8859-1"?><testsuite/>', "JUNIT_UNSUPPORTED_ENCODING")
        self.assert_rejected('<testsuite/>'.encode("utf-16-le"), "JUNIT_INVALID_XML")
        self.assert_rejected(b'<?xml version="1.1"?><testsuite/>', "JUNIT_UNSUPPORTED_XML_VERSION")

    def test_finite_nonnegative_times_and_integer_counts_are_required(self):
        for attributes in ('time="NaN"', 'time="Infinity"', 'time="1e309"', 'time="-1"',
                           'tests="-1"', 'errors="1.2"', 'tests="9223372036854775808"', 'tests="' + '9' * 5000 + '"'):
            with self.subTest(attributes=attributes):
                self.assert_rejected(xml(PASS, attributes=attributes), "JUNIT_INVALID_NUMBER")
        self.assert_rejected(xml(PASS.replace('0.01', 'nan')), "JUNIT_INVALID_NUMBER")
        self.assert_rejected(xml('<testcase name="bad" assertions="NaN"/>'), "JUNIT_INVALID_NUMBER")

    def test_exact_two_mib_boundary_and_larger_document(self):
        prefix, suffix = b'<testsuites><!--', b'--></testsuites>'
        exact = prefix + b'x' * (2 * 1024 * 1024 - len(prefix) - len(suffix)) + suffix
        self.assertEqual(parse_junit_xml(exact)["counts"]["records"], 0)
        self.assert_rejected(exact + b' ', "JUNIT_TOO_LARGE")

    def test_depth_limit_is_checked_before_unsupported_shape(self):
        self.assert_rejected(('<a>' * 17 + '</a>' * 17).encode(), "JUNIT_TOO_DEEP")

    def test_testcase_limit_counts_same_name_records_too(self):
        valid = xml(*(['<testcase name="same"/>'] * 10_000))
        self.assertEqual(parse_junit_xml(valid)["counts"]["records"], 10_000)
        self.assert_rejected(xml(*(['<testcase name="same"/>'] * 10_001)), "JUNIT_TOO_MANY_RECORDS")

    def test_element_limit_applies_to_non_testcase_payload(self):
        self.assert_rejected(b'<testsuites>' + b'<x/>' * 100_000 + b'</testsuites>', "JUNIT_TOO_MANY_ELEMENTS")

    def test_unregistered_nested_suites_namespaces_and_mixed_outcomes_are_rejected(self):
        for raw in (b'<results/>', b'<testsuites><testsuite><testsuite/></testsuite></testsuites>',
                    b'<ns:testsuite xmlns:ns="urn:other"/>', xml('<testcase name="bad"><failure/><error/></testcase>'),
                    xml('<testcase/>'), xml('<testcase name="bad">unexpected text</testcase>'),
                    xml('<testcase name="bad"><failure><custom/></failure></testcase>')):
            with self.subTest(raw=raw):
                self.assert_rejected(raw, "JUNIT_UNSUPPORTED_SHAPE")

    def test_default_namespace_prefixed_attribute_and_unused_declarations_are_rejected(self):
        for raw in (
            b'<testsuite xmlns="urn:other"><testcase name="foreign"/></testsuite>',
            b'<testsuites><testsuite><testcase xmlns="urn:other" name="foreign"/></testsuite></testsuites>',
            b'<testsuite xmlns:other="urn:other"><testcase name="foreign"/></testsuite>',
            b'<testsuite xmlns:other="urn:other" other:attribute="value"><testcase name="foreign"/></testsuite>',
            b'<testsuite xml:space="preserve"><testcase name="foreign"/></testsuite>',
        ):
            with self.subTest(raw=raw):
                self.assert_rejected(raw, "JUNIT_UNSUPPORTED_SHAPE")
                observed = observe_pytest(0, raw)
                self.assertEqual(observed["observation"], "错误")
                self.assertEqual(observed["collection_error"]["code"], "JUNIT_UNSUPPORTED_SHAPE")

    def test_single_suite_root_and_properties_and_output_are_retained(self):
        raw = ('<testsuite name="suite" time=".1"><properties><property name="来源" value="fixture"/></properties>'
               '<testcase name="one"><properties><property name="case" value="stable"/></properties><system-out>text</system-out></testcase>'
               '<system-err>suite log</system-err></testsuite>').encode()
        result = parse_junit_xml(raw)
        self.assertEqual(result["suites"][0]["properties"][0]["name"], "来源")
        self.assertEqual(result["records"][0]["properties"][0]["value"], "stable")
        self.assertEqual(result["suites"][0]["output"][0]["text"], "suite log")

    def test_python_type_errors_do_not_silently_change_exit_or_xml_facts(self):
        self.assert_rejected("<testsuite/>", "JUNIT_INPUT_TYPE")
        for code, reason in ((True, "exited"), ("0", "exited"), (0, ""), (0, None)):
            with self.subTest(code=code, reason=reason), self.assertRaises(ValueError):
                observe_pytest(code, xml(PASS), exit_reason=reason)


if __name__ == "__main__":
    unittest.main(verbosity=2)
