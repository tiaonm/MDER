"""D149专属工程用例：良性源码字符串只作AST输入，从不导入或执行。

内部语料不是独立保留集；测试覆盖API身份、来源传播、Loader、未知、位置与
终止，不能由通过数推导实际部署可利用性或全项目覆盖。
"""
import json
from pathlib import Path
import unittest

from product_console.security.ai import deserialization_engine as engine
from product_console.security import contracts

ROOT = Path(__file__).resolve().parents[3]
CORPUS = json.loads((ROOT / "rules/python-request-deserialization/0.1.0-rc1/corpus.json").read_bytes())
DJANGO = "from django.http import HttpResponse\nimport pickle, yaml, base64, json\n"


class DeserializationTests(unittest.TestCase):
    """各方法独立调用纯分析入口；错误和未知分别断言，不能空跑过正例。"""
    def check_case(self, identity):
        case = next(row for row in CORPUS["cases"] if row["id"] == identity)
        result = engine.analyze(case["source"].encode(), case["path"], engine.recipe())
        hit, gap = bool(result["candidates"]), bool(result["gaps"])
        passed = {"candidate": hit, "no_candidate": not hit and not gap, "gap": not hit and gap}[case["expected"]]
        self.assertTrue(passed, (identity, result))
        self.assertFalse(result["source_execution"])
        self.assertFalse(result["security_confirmation"])
        for candidate in result["candidates"]:
            self.assertEqual(candidate["classification"], "candidate_only")
            self.assertTrue(candidate["review_required"])
            self.assertTrue(candidate["evidence"])
        return result

    def test_01_django_cookie_pickle(self): self.check_case("django-cookie-pickle")
    def test_02_django_post_keyword(self): self.check_case("django-post-keyword")
    def test_03_django_body(self): self.check_case("django-body")
    def test_04_django_upload_pickle(self): self.check_case("django-upload-pickle")
    def test_05_django_upload_yaml(self): self.check_case("django-upload-yaml")
    def test_06_yaml_loader_keyword(self): self.check_case("yaml-loader-keyword")
    def test_07_yaml_unsafe_load(self): self.check_case("yaml-unsafe-load")
    def test_08_flask_cookie(self): self.check_case("flask-cookie")
    def test_09_flask_file_read(self): self.check_case("flask-data-read")
    def test_10_flask_get_data(self): self.check_case("flask-get-data")
    def test_11_import_alias(self): self.check_case("import-alias")
    def test_12_from_alias(self): self.check_case("from-alias")
    def test_13_safe_load(self): self.check_case("safe-load")
    def test_14_safe_loader(self): self.check_case("safe-loader")
    def test_15_json_normal(self): self.check_case("json-normal")
    def test_16_local_literal(self): self.check_case("local-literal")
    def test_17_constant_override(self): self.check_case("constant-override")
    def test_18_unreachable(self): self.check_case("unreachable")
    def test_19_dead_branch(self): self.check_case("dead-branch")
    def test_20_map_selector_not_value(self): self.check_case("safe-map-selector")
    def test_21_missing_loader(self): self.check_case("missing-loader")
    def test_22_full_loader_version(self): self.check_case("full-loader-version")
    def test_23_unknown_loader(self): self.check_case("unknown-loader")
    def test_24_local_file_unknown(self): self.check_case("local-file-unknown")
    def test_25_keyword_expansion(self): self.check_case("keyword-expansion")
    def test_26_ordinary_wrapper_gap(self): self.check_case("ordinary-wrapper")
    def test_27_cross_file_wrapper_gap(self): self.check_case("cross-file-wrapper")
    def test_28_unsupported_loop_gap(self): self.check_case("unsupported-loop")

    def analyze(self, body):
        return engine.analyze((DJANGO + body).encode(), "review.py", engine.recipe())

    def test_29_module_rebinding_kills_sink(self):
        result = self.analyze("pickle = object()\ndef view(request):\n    return pickle.loads(request.body)\n")
        self.assertFalse(result["candidates"])

    def test_30_parameter_shadow_kills_sink(self):
        result = self.analyze("def view(request,pickle):\n    return pickle.loads(request.body)\n")
        self.assertFalse(result["candidates"])

    def test_31_flask_request_shadow(self):
        result = engine.analyze(b"from flask import request\nimport pickle\ndef view(request):\n    return pickle.loads(request.data)\n", "review.py", engine.recipe())
        self.assertFalse(result["candidates"])

    def test_32_safe_loader_alias(self):
        result = self.analyze("from yaml import SafeLoader as S\ndef view(request):\n    return yaml.load(request.body,Loader=S)\n")
        self.assertFalse(result["candidates"])
        self.assertFalse(result["gaps"])

    def test_33_data_drives_unsafe_loader(self):
        analyzer = engine.Analyzer((DJANGO + "def view(request):\n    return yaml.load(request.body,yaml.Loader)\n").encode(), "a.py", engine.recipe())
        analyzer.models["unsafe_loaders"] = []
        result = analyzer.run()
        self.assertFalse(result["candidates"])
        self.assertEqual(result["gaps"][0]["reason"], "loader_identity_or_version_unknown")

    def test_34_bom_crlf_exact_sink_bytes(self):
        raw = b"\xef\xbb\xbf" + (DJANGO + "def view(request):\n    return pickle.loads(request.body)\n").replace("\n", "\r\n").encode()
        result = engine.analyze(raw, "a.py", engine.recipe())
        point = result["candidates"][0]
        self.assertEqual(raw[point["start_byte"]:point["end_byte"]], b"pickle.loads(request.body)")

    def test_35_try_nested_source_branch(self):
        result = self.analyze("def view(request):\n    if request.user.is_authenticated:\n        try:\n            value=request.FILES['file']\n            return yaml.load(value,yaml.Loader)\n        except ValueError:\n            return None\n")
        self.assertEqual(len(result["candidates"]), 1)

    def test_36_both_branches_return_no_later_sink(self):
        result = self.analyze("def view(request):\n    if request.method=='GET':\n        return None\n    else:\n        return None\n    return pickle.loads(request.body)\n")
        self.assertFalse(result["candidates"])

    def test_37_recipe_unknown_fields_rejected(self):
        value = engine.recipe(); value["arbitrary_callback"] = "not executable"
        with self.assertRaises(contracts.StoreError): engine.validate_recipe(value)

    def test_38_recipe_copy_does_not_modify_global(self):
        value = engine.recipe(); value["limits"]["file_bytes"] = 1
        self.assertEqual(engine.recipe()["limits"]["file_bytes"], 262144)

    def test_39_invalid_syntax_is_gap(self):
        result = engine.analyze(b"def invalid(:\n", "a.py", engine.recipe())
        self.assertEqual(result["gaps"][0]["reason"], "source_parse_failed")

    def test_40_unsupported_encoding_is_gap(self):
        result = engine.analyze(b"# coding: latin-1\nvalue='normal'\n", "a.py", engine.recipe())
        self.assertEqual(result["gaps"][0]["reason"], "unsupported_encoding")

    def test_41_project_output_and_boundaries(self):
        result = engine.analyze_project({"a.py": (DJANGO + "def view(request):\n return pickle.loads(request.body)\n").encode(), "helper.py": b"def parse(value):\n return value\n"}, engine.recipe())
        self.assertEqual(result["schema"], "experience-project-review/1")
        self.assertEqual(len(result["files"]), 2)
        self.assertFalse(result["source_execution"])

    def test_42_project_limit_rejected(self):
        with self.assertRaises(contracts.StoreError): engine.analyze_project({str(i)+".py": b"pass" for i in range(129)}, engine.recipe())

    def test_43_unsupported_language_is_gap(self):
        result = engine.analyze(b"normal", "a.js", engine.recipe())
        self.assertEqual(result["gaps"][0]["reason"], "unsupported_language")

    def test_44_source_size_is_gap(self):
        result = engine.analyze(b" " * 262145, "a.py", engine.recipe())
        self.assertEqual(result["gaps"][0]["reason"], "source_byte_limit")

    def test_45_django_nonexistent_flask_method_not_source(self):
        result = self.analyze("def view(request):\n    return pickle.loads(request.get_data())\n")
        self.assertFalse(result["candidates"])
        self.assertTrue(result["gaps"])

    def test_46_flask_json_container_get(self):
        raw = b"from flask import request\nimport pickle\ndef view():\n    return pickle.loads(request.get_json().get('state'))\n"
        result = engine.analyze(raw, "a.py", engine.recipe())
        self.assertEqual(len(result["candidates"]), 1)

    def test_47_class_method_explicit_request(self):
        result = self.analyze("class View:\n    def get(self,request):\n        return pickle.loads(request.body)\n")
        self.assertEqual(len(result["candidates"]), 1)

    def test_48_data_drives_sink(self):
        analyzer = engine.Analyzer((DJANGO + "def view(request):\n    return pickle.loads(request.body)\n").encode(), "a.py", engine.recipe())
        del analyzer.models["sinks"]["pickle.loads"]
        result = analyzer.run()
        self.assertFalse(result["candidates"])
        self.assertTrue(result["gaps"])

    def test_49_json_result_retains_origin(self): self.check_case("json-result-remains-request")
    def test_50_safe_yaml_result_retains_origin(self): self.check_case("safe-yaml-result-remains-request")
    def test_51_safe_loader_result_retains_origin(self): self.check_case("safe-loader-result-remains-request")
    def test_52_locally_serialized_not_raw_request_stream(self): self.check_case("locally-serialized-normal")

    def test_53_root_local_pickle_module_shadows_model(self):
        result = engine.analyze_project({"pickle.py": b"def loads(value):\n return value\n",
            "view.py": (DJANGO+"def view(request):\n return pickle.loads(request.body)\n").encode()}, engine.recipe())
        view = next(row for row in result["files"] if row["path"] == "view.py")
        self.assertFalse(view["candidates"])
        self.assertTrue(any(g["reason"] == "project_local_module_shadows_registered_model" for g in view["gaps"]))

    def test_54_root_local_yaml_package_shadows_model(self):
        result = engine.analyze_project({"yaml/__init__.py": b"def load(value,Loader=None):\n return value\n",
            "view.py": (DJANGO+"def view(request):\n return yaml.load(request.body,yaml.Loader)\n").encode()}, engine.recipe())
        view = next(row for row in result["files"] if row["path"] == "view.py")
        self.assertFalse(view["candidates"])
        self.assertTrue(view["gaps"])

    def test_55_single_file_import_scope_explicit(self):
        result = self.analyze("def view(request):\n return pickle.loads(request.body)\n")
        self.assertEqual(result["binding_evidence"][0]["import_scope"], "single_file_no_project_search_path_context")

    def test_56_literal_short_circuit_does_not_evaluate_sink(self):
        result = self.analyze("def view(request):\n False and pickle.loads(request.body)\n True or pickle.loads(request.body)\n")
        self.assertFalse(result["candidates"])
        self.assertFalse(result["gaps"])

    def test_57_not_true_dead_branch(self):
        result = self.analyze("def view(request):\n if not True:\n  pickle.loads(request.body)\n")
        self.assertFalse(result["candidates"])

    def test_58_literal_conditional_expression(self):
        result = self.analyze("def view(request):\n return None if True else pickle.loads(request.body)\n")
        self.assertFalse(result["candidates"])

    def test_59_unknown_finally_origin_not_clean(self):
        result = self.analyze("def view(request):\n try:\n  value=request.body\n  return None\n finally:\n  pickle.loads(value)\n")
        self.assertTrue(result["candidates"] or result["gaps"])

    def test_60_unknown_or_constant_does_not_clean_request(self):
        result = self.analyze("def view(request):\n return pickle.loads(request.body or b'normal')\n")
        self.assertTrue(result["candidates"] or result["gaps"])

    def test_61_root_local_flask_module_not_request_model(self):
        result = engine.analyze_project({"flask.py": b"request=None\n", "view.py":
            b"from flask import request\nimport pickle\ndef view():\n return pickle.loads(request.data)\n"}, engine.recipe())
        view = next(row for row in result["files"] if row["path"] == "view.py")
        self.assertFalse(view["candidates"])
        self.assertTrue(view["gaps"])

    def test_62_safe_parser_model_is_data_driven(self):
        analyzer = engine.Analyzer((DJANGO+"def view(request):\n return pickle.loads(json.loads(request.body)['blob'])\n").encode(), "a.py", engine.recipe())
        analyzer.models["safe_result_preserving"] = {}
        result = analyzer.run()
        self.assertFalse(result["candidates"])
        self.assertTrue(result["gaps"])

    def test_63_return_path_assignment_reaches_finally(self):
        result = self.analyze("def view(request):\n value=b'fixed'\n try:\n  value=request.body\n  return None\n finally:\n  pickle.loads(value)\n")
        self.assertTrue(result["candidates"])

    def test_64_return_path_constant_overwrite_reaches_finally(self):
        result = self.analyze("def view(request):\n value=request.body\n try:\n  value=b'fixed'\n  return None\n finally:\n  pickle.loads(value)\n")
        self.assertFalse(result["candidates"])
        self.assertFalse(result["gaps"])

    def test_65_finally_assignment_flows_to_continuation(self):
        result = self.analyze("def view(request):\n value=b'fixed'\n try:\n  pass\n finally:\n  value=request.body\n return pickle.loads(value)\n")
        self.assertTrue(result["candidates"])

    def test_66_explicit_raise_assignment_reaches_except(self):
        result = self.analyze("def view(request):\n value=b'fixed'\n try:\n  value=request.body\n  raise ValueError('normal')\n except ValueError:\n  return pickle.loads(value)\n")
        self.assertTrue(result["candidates"])

    def test_67_try_else_assignment_reaches_continuation(self):
        result = self.analyze("def view(request):\n value=b'fixed'\n try:\n  pass\n except ValueError:\n  value=b'fixed'\n else:\n  value=request.body\n return pickle.loads(value)\n")
        self.assertTrue(result["candidates"] or result["gaps"])

    def test_68_exception_binding_shadows_and_clears_api(self):
        result = self.analyze("def view(request):\n try:\n  raise ValueError('normal')\n except ValueError as pickle:\n  pass\n return pickle.loads(request.body)\n")
        self.assertFalse(result["candidates"])
        self.assertTrue(result["gaps"])

    def test_69_raise_operand_is_evaluated(self):
        result = self.analyze("def view(request):\n raise ValueError(pickle.loads(request.body))\n")
        self.assertTrue(result["candidates"])

    def test_70_augmented_assignment_never_silently_clean(self):
        result = self.analyze("def view(request):\n value=b''\n value+=request.body\n return pickle.loads(value)\n")
        self.assertTrue(result["candidates"] or result["gaps"])

    def test_71_named_expression_overwrite_kills_old_input(self):
        result = self.analyze("def view(request):\n value=request.body\n (value:=b'fixed')\n return pickle.loads(value)\n")
        self.assertFalse(result["candidates"])

    def test_72_shared_module_alias_attribute_rebinding(self):
        result = self.analyze("alias=pickle\nalias.loads=lambda value:value\ndef view(request):\n return pickle.loads(request.body)\n")
        self.assertFalse(result["candidates"])

    def test_73_assert_operand_is_not_silently_ignored(self):
        result = self.analyze("def view(request):\n assert pickle.loads(request.body)\n")
        self.assertTrue(result["candidates"] or result["gaps"])

    def test_74_multiple_terminated_paths_each_reach_finally(self):
        result = self.analyze("def view(request):\n value=b'fixed'\n try:\n  if request.method=='GET':\n   value=request.body\n   return None\n  else:\n   value=b'fixed'\n   return None\n finally:\n  pickle.loads(value)\n")
        self.assertTrue(result["candidates"])

    def test_75_failed_assert_message_is_evaluated(self):
        result = self.analyze("def view(request):\n assert False, pickle.loads(request.body)\n")
        self.assertTrue(result["candidates"])

    def test_76_success_assert_message_is_not_evaluated(self):
        result = self.analyze("def view(request):\n assert True, pickle.loads(request.body)\n")
        self.assertFalse(result["candidates"])

    def test_77_conditional_entry_definition_is_not_silently_clean(self):
        result = self.analyze("if True:\n def view(request):\n  return pickle.loads(request.body)\n")
        self.assertTrue(result["candidates"] or result["gaps"])

    def test_78_captured_original_function_survives_module_rebinding(self):
        result = self.analyze("from pickle import loads as original\nalias=pickle\nalias.loads=lambda value:value\ndef view(request):\n return original(request.body)\n")
        self.assertTrue(result["candidates"])

    def test_79_finally_return_stops_later_sink(self):
        result = self.analyze("def view(request):\n try:\n  value=request.body\n finally:\n  return None\n return pickle.loads(value)\n")
        self.assertFalse(result["candidates"])

    def test_80_except_return_still_runs_finally(self):
        result = self.analyze("def view(request):\n value=request.body\n try:\n  raise ValueError('normal')\n except ValueError:\n  return None\n finally:\n  pickle.loads(value)\n")
        self.assertTrue(result["candidates"])

    def test_81_tuple_return_evaluates_sink(self):
        result = self.analyze("def view(request):\n return (pickle.loads(request.body), 1)\n")
        self.assertTrue(result["candidates"])

    def test_82_tuple_named_expression_updates_binding(self):
        result = self.analyze("def view(request):\n value=request.body\n ((value:=b'fixed'),)\n return pickle.loads(value)\n")
        self.assertFalse(result["candidates"])

    def test_83_unexecuted_nested_function_not_exception_path(self):
        result = self.analyze("def view(request):\n value=b'fixed'\n try:\n  def helper():\n   unknown_call()\n except ValueError:\n  value=request.body\n finally:\n  pickle.loads(value)\n")
        self.assertFalse(result["candidates"])
        self.assertTrue(result["gaps"])

    def test_84_conditional_class_entry_not_silently_clean(self):
        result = self.analyze("if True:\n class View:\n  def get(self,request):\n   return pickle.loads(request.body)\n")
        self.assertTrue(result["candidates"] or result["gaps"])

    def test_85_unsupported_comprehension_is_gap(self):
        result = self.analyze("def view(request):\n return [pickle.loads(value) for value in request.POST.get('items')]\n")
        self.assertTrue(result["gaps"])

    def test_86_list_element_retains_request_origin(self):
        result = self.analyze("def view(request):\n value=[request.body][0]\n return pickle.loads(value)\n")
        self.assertTrue(result["candidates"])


if __name__ == "__main__":
    unittest.main()
