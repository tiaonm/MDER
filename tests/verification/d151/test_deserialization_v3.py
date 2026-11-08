"""D151 Python3类型、函数模型及E摘要消费的良性正负例；不执行目标源码。"""
import unittest
from product_console.security.ai import deserialization_engine_v3 as e

DJANGO = 'from django.http import HttpResponse\nimport pickle,base64,yaml\n'
FLASK = 'from flask import Flask,request,url_for\nimport pickle,base64,yaml\napp=Flask(__name__)\n'


class TypedDeserialization(unittest.TestCase):
    """来源、类型、控制流分别断言，不能将必先异常或未知绑定算成风险检出。"""
    def analyze(self, body, header=DJANGO):
        return e.analyze((header+body).encode(),'app/views.py',e.recipe())

    def hit(self,result):
        self.assertTrue(result['candidates'],result)
        return result['candidates'][0]

    def clean(self,result):
        self.assertFalse(result['candidates'],result)
        self.assertFalse(result['gaps'],result)
        return result

    def limited(self,result):
        self.assertFalse(result['candidates'],result)
        self.assertTrue(result['gaps'],result)
        return result

    def type_error(self,result):
        self.clean(result)
        self.assertTrue(any(row.get('reason')=='definite_type_error_before_deserialization'
            for row in result['coverage_limitations']),result)

    def test_01_django_body_bytes_is_candidate(self):
        self.hit(self.analyze('def view(request):\n return pickle.loads(request.body)\n'))

    def test_02_django_form_text_is_invalid_pickle_input(self):
        self.type_error(self.analyze('def view(request):\n return pickle.loads(request.POST["state"])\n'))

    def test_03_text_encode_restores_binary_candidate(self):
        self.hit(self.analyze('def view(request):\n return pickle.loads(request.POST["state"].encode())\n'))

    def test_04_django_cookie_base64_is_bytes(self):
        self.hit(self.analyze('def view(request):\n return pickle.loads(base64.b64decode(request.COOKIES["state"]))\n'))

    def test_05_flask_cookie_text_not_binary(self):
        self.type_error(self.analyze('def view():\n return pickle.loads(request.cookies.get("state"))\n',FLASK))

    def test_06_flask_cookie_base64_is_binary(self):
        self.hit(self.analyze('def view():\n return pickle.loads(base64.b64decode(request.cookies.get("state")))\n',FLASK))

    def test_07_unknown_origin_decode_still_proves_text(self):
        self.type_error(self.analyze('def view(data):\n value=base64.b64decode(data).decode()\n return pickle.loads(value)\n'))

    def test_08_decode_then_encode_keeps_origin(self):
        self.hit(self.analyze('def view(request):\n return pickle.loads(base64.b64decode(request.body).decode().encode())\n'))

    def test_09_mixed_text_binary_branch_retains_possible_binary_risk(self):
        self.hit(self.analyze('def view(request):\n data=request.body if request.POST.get("flag") else request.POST["data"]\n return pickle.loads(data)\n'))

    def test_10_unknown_receiver_decode_not_typed_from_name(self):
        self.limited(self.analyze('def view(value):\n return pickle.loads(value.decode())\n'))

    def test_11_unknown_url_for_receiver_not_exempted(self):
        self.limited(self.analyze('from mystery import url_for\ndef view(request):\n return url_for(request.POST["path"])\n'))

    def test_12_accurate_flask_url_for_not_deserializer_wrapper(self):
        self.clean(self.analyze('def view():\n return url_for("home",name=request.args.get("name"))\n',FLASK))

    def test_13_url_for_result_is_text_not_global_source_cleaning(self):
        self.type_error(self.analyze('def view():\n return pickle.loads(url_for("home",q=request.args.get("q")))\n',FLASK))

    def test_14_get_data_default_is_bytes(self):
        self.hit(self.analyze('def view():\n return pickle.loads(request.get_data())\n',FLASK))

    def test_15_get_data_as_text_is_not_bytes(self):
        self.type_error(self.analyze('def view():\n return pickle.loads(request.get_data(as_text=True))\n',FLASK))

    def test_16_dynamic_as_text_keeps_possible_binary_branch(self):
        self.hit(self.analyze('def view(flag):\n return pickle.loads(request.get_data(as_text=flag))\n',FLASK))

    def test_17_fromhex_text_has_binary_result(self):
        self.hit(self.analyze('def view(request):\n return pickle.loads(bytes.fromhex(request.POST["state"]))\n'))

    def test_18_fromhex_bytes_is_known_type_error(self):
        result=self.clean(self.analyze('def view(request):\n return pickle.loads(bytes.fromhex(request.body))\n'))
        self.assertTrue(any(row.get('reason')=='fromhex_requires_text' for row in result['coverage_limitations']))

    def test_19_file_relay_preserves_binary_type(self):
        self.hit(self.analyze('def view(request):\n with open("state","wb") as stream:stream.write(request.body)\n with open("state","rb") as stream:return pickle.loads(stream.read())\n'))

    def test_20_definite_exception_stops_following_statement(self):
        self.clean(self.analyze('def view(request):\n pickle.loads(request.POST["text"])\n return pickle.loads(request.body)\n'))

    def test_21_matching_exception_handler_stays_reachable(self):
        self.hit(self.analyze('def view(request):\n try:pickle.loads(request.POST["text"])\n except TypeError:return pickle.loads(request.body)\n'))

    def test_22_wrong_exception_handler_does_not_receive_type_error(self):
        self.clean(self.analyze("def view(request):\n try:pickle.loads('fixed text')\n except ValueError:return pickle.loads(request.body)\n"))

    def test_23_finally_is_reachable_after_definite_raise(self):
        self.hit(self.analyze('def view(request):\n try:pickle.loads(request.POST["text"])\n finally:pickle.loads(request.body)\n'))

    def test_24_failed_assignment_does_not_commit_rhs(self):
        self.hit(self.analyze('def view(request):\n data=request.body\n try:data=pickle.loads(request.POST["text"])\n except TypeError:return pickle.loads(data)\n'))

    def test_25_invalid_literal_decode_is_not_source_risk(self):
        self.clean(self.analyze('value=pickle.loads(b"\\xff".decode())\n'))

    def test_26_literal_codec_changes_actual_mapping_key(self):
        self.clean(self.analyze('def view(request):\n data={b"key":b"fixed"}["key".encode()]\n return pickle.loads(data)\n'))

    def test_27_joined_value_type_does_not_overwrite_disagreement(self):
        merged=e._join(e.Value('input',sources=({'a':1},),value_type='bytes'),e.Value('input',sources=({'b':1},),value_type='text'))
        self.assertEqual(merged.value_type,'unknown');self.assertEqual(len(merged.sources),2)

    def test_28_literal_bytes_decode_proves_text(self):
        self.type_error(self.analyze('value=pickle.loads(b"fixed".decode())\n'))

    def test_29_bytes_encode_has_definite_attribute_error(self):
        result=self.clean(self.analyze('def view(request):\n return pickle.loads(request.body.encode())\n'))
        self.assertTrue(any(row.get('exception')=='AttributeError'for row in result['coverage_limitations']))

    def test_30_runtime_condition_is_explicit_not_deployment_claim(self):
        result=self.analyze('value=1\n');self.assertEqual(result['runtime_condition']['python_major'],3)
        self.assertIs(result['runtime_condition']['deployment_verified'],False)

    def test_31_rebound_url_for_is_not_trusted(self):
        self.limited(self.analyze('from mystery import helper\nurl_for=helper\ndef view():\n return url_for(request.args.get("q"))\n',FLASK))

    def test_32_flask_data_decode_becomes_text(self):
        self.type_error(self.analyze('def view():\n return pickle.loads(request.data.decode())\n',FLASK))

    def test_33_upload_read_returns_binary(self):
        self.hit(self.analyze('def view(request):\n return pickle.loads(request.FILES["data"].read())\n'))

    def test_34_unsupported_type_is_not_implicitly_clean(self):
        self.limited(self.analyze('def view(data):\n return pickle.loads(data)\n'))

    def test_35_bytes_constructor_without_encoding_is_type_error(self):
        result=self.clean(self.analyze('def view(request):\n return pickle.loads(bytes(request.POST["data"]))\n'))
        self.assertTrue(any(row.get('reason')=='text_to_bytes_requires_encoding'for row in result['coverage_limitations']))

    def test_36_bytes_constructor_with_encoding_is_candidate(self):
        self.hit(self.analyze('def view(request):\n return pickle.loads(bytes(request.POST["data"],"utf8"))\n'))

    def test_37_dynamic_loader_remains_gap(self):
        self.limited(self.analyze('def view(request,loader):\n return yaml.load(request.body,Loader=loader)\n'))

    def test_38_safe_yaml_not_dangerous(self):
        self.clean(self.analyze('def view(request):\n return yaml.safe_load(request.body)\n'))

    def test_39_unknown_codec_charset_does_not_drop_source(self):
        self.hit(self.analyze('def view(request,charset):\n return pickle.loads(request.POST["state"].encode(charset))\n'))

    def test_40_route_parameter_text_needs_explicit_byte_conversion(self):
        self.type_error(self.analyze('@app.route("/<data>")\ndef view(data):\n return pickle.loads(base64.b64decode(data).decode())\n',FLASK))

    def test_41_text_file_read_not_binary_pickle_input(self):
        self.type_error(self.analyze('def view(request):\n with open("state","wb") as stream:stream.write(request.body)\n with open("state","r") as stream:return pickle.loads(stream.read())\n'))

    def test_42_text_write_binary_read_yields_binary_content(self):
        self.hit(self.analyze('def view(request):\n with open("state","w") as stream:stream.write(request.POST["state"])\n with open("state","rb") as stream:return pickle.loads(stream.read())\n'))

    def test_43_binary_file_rejects_text_write_before_relay(self):
        result=self.clean(self.analyze('def view(request):\n with open("state","wb") as stream:stream.write(request.POST["state"])\n with open("state","rb") as stream:return pickle.loads(stream.read())\n'))
        self.assertTrue(any(row.get('reason')=='definite_file_write_type_mismatch'for row in result['coverage_limitations']))

    def test_44_text_file_rejects_binary_write_before_relay(self):
        self.clean(self.analyze('def view(request):\n with open("state","w") as stream:stream.write(request.body)\n with open("state","rb") as stream:return pickle.loads(stream.read())\n'))

    def test_45_pickle_load_text_stream_is_definite_type_failure(self):
        self.type_error(self.analyze('def view(request):\n with open("state","r") as stream:return pickle.load(stream)\n'))

    def test_46_pickle_load_binary_unknown_content_remains_gap(self):
        self.limited(self.analyze('def view(request):\n with open("state","rb") as stream:return pickle.load(stream)\n'))

    def test_47_unknown_receiver_same_url_for_name_keeps_unknown_type(self):
        self.limited(self.analyze('def view(request,helper):\n return pickle.loads(helper.url_for(request.body))\n'))

    def test_48_prior_request_evaluation_can_still_throw_other_exception(self):
        result=self.analyze('def view(request):\n try:pickle.loads(request.POST["text"])\n except ValueError:return pickle.loads(request.body)\n')
        self.assertTrue(result['gaps'],result)

    def test_49_typed_branch_same_bytes_preserves_bytes(self):
        merged=e._join(e.Value('input',sources=({'a':1},),value_type='bytes'),e.Value('input',sources=({'b':1},),value_type='bytes'))
        self.assertEqual(merged.value_type,'bytes')

    def test_50_pure_literal_type_error_does_not_call_other_handler(self):
        self.clean(self.analyze('def view(request):\n try:pickle.loads("constant")\n except KeyError:return pickle.loads(request.body)\n'))

    def test_51_load_accepts_uploaded_file_protocol_not_raw_bytes(self):
        self.hit(self.analyze('def view(request):\n return pickle.load(request.FILES["state"])\n'))

    def test_52_load_raw_bytes_is_not_file_protocol(self):
        result=self.clean(self.analyze('def view(request):\n return pickle.load(request.body)\n'))
        self.assertTrue(any(row.get('reason')=='pickle_load_requires_file_protocol'for row in result['coverage_limitations']))

    def test_53_loads_file_object_requires_explicit_read(self):
        result=self.clean(self.analyze('def view(request):\n with open("state","rb") as stream:return pickle.loads(stream)\n'))
        self.assertTrue(any(row.get('reason')=='pickle_loads_rejects_file_object'for row in result['coverage_limitations']))

    def test_54_pickle_dump_requires_binary_writer(self):
        self.clean(self.analyze('def view(request):\n with open("state","w") as stream:pickle.dump({"x":1},stream)\n return pickle.loads(request.body)\n'))

    def test_55_E_parameter_request_reaches_callee_cookie(self):
        result=self.analyze('def load(req):\n return pickle.loads(base64.b64decode(req.cookies["state"]))\ndef view():\n return load(request)\n',FLASK)
        candidate=self.hit(result)
        self.assertTrue(candidate['e_summary_refs'])
        self.assertTrue(result['e_summary_evidence'])
        self.assertIn('local_function_parameter',{row['role']for row in candidate['evidence']})

    def test_56_E_return_value_reaches_caller_sink(self):
        result=self.analyze('def body(req):\n return req.data\ndef view():\n return pickle.loads(body(request))\n',FLASK)
        candidate=self.hit(result)
        self.assertIn('local_function_parameter',{row['role']for row in candidate['evidence']})
        self.assertTrue(any(row['return_parameter_relations']for row in result['e_summary_evidence']))

    def test_57_E_keyword_argument_binding(self):
        self.hit(self.analyze('def load(req):\n return pickle.loads(base64.b64decode(req.cookies["state"]))\ndef view():\n return load(req=request)\n',FLASK))

    def test_58_E_default_argument_binding(self):
        self.hit(self.analyze('def load(req,enabled=False):\n return pickle.loads(base64.b64decode(req.cookies["state"]))\ndef view():\n return load(request)\n',FLASK))

    def test_59_E_constant_call_cannot_gain_request_taint(self):
        self.clean(self.analyze('def body(value):\n return value\ndef view():\n return pickle.loads(body(b"fixed"))\n',FLASK))

    def test_60_E_shadowed_callee_not_called_from_name(self):
        self.limited(self.analyze('from mystery import other\ndef body(value):\n return value\nbody=other\ndef view(request):\n return pickle.loads(body(request.body))\n'))

    def test_61_E_recursive_call_stays_gap(self):
        self.limited(self.analyze('def body(value):\n return body(value)\ndef view(request):\n return pickle.loads(body(request.body))\n'))

    def test_62_E_expanded_arguments_not_guessed(self):
        self.limited(self.analyze('def load(req):\n return pickle.loads(req.data)\ndef view(kwargs):\n return load(**kwargs)\n',FLASK))

    def test_63_E_missing_required_argument_stays_gap(self):
        self.limited(self.analyze('def load(req):\n return pickle.loads(req.data)\ndef view():\n return load()\n',FLASK))

    def test_64_E_local_return_text_type_is_consumed(self):
        self.type_error(self.analyze('def text(req):\n return base64.b64decode(req.data).decode()\ndef view():\n return pickle.loads(text(request))\n',FLASK))

    def test_65_E_two_local_boundaries_keep_evidence(self):
        result=self.analyze('def body(req):\n return req.data\ndef wrapper(req):\n return body(req)\ndef view():\n return pickle.loads(wrapper(request))\n',FLASK)
        self.hit(result);self.assertEqual(len(result['e_summary_evidence']),2)

    def test_66_E_beyond_explanation_bound_keeps_gap(self):
        self.limited(self.analyze('def a(req):\n return req.data\ndef b(req):\n return a(req)\ndef c(req):\n return b(req)\ndef view():\n return pickle.loads(c(request))\n',FLASK))

    def test_67_E_global_effect_cannot_be_called_pure(self):
        self.limited(self.analyze('def load(req):\n global seen\n seen=req.data\n return pickle.loads(req.data)\ndef view():\n return load(request)\n',FLASK))

    def test_68_E_file_effect_cannot_borrow_caller_heap(self):
        self.limited(self.analyze('def load(req):\n with open("state","rb") as stream:return pickle.load(stream)\ndef view():\n return load(request)\n',FLASK))

    def test_69_E_argument_alias_keeps_original_function_identity(self):
        self.hit(self.analyze('def body(value):\n return value\nalias=body\ndef body(value):\n return b"fixed"\ndef view(request):\n return pickle.loads(alias(request.body))\n'))

    def test_70_E_apply_return_not_untrusted_class_runtime_execution(self):
        result=self.analyze('class Preferences:\n pass\ndef load(req):\n try:return pickle.loads(base64.b64decode(req.cookies["state"]))\n except:return Preferences()\ndef view():\n return load(request)\n',FLASK)
        self.hit(result);self.assertTrue(result['e_summary_evidence'])

    def test_71_E_body_raise_stops_caller_following_statement(self):
        self.clean(self.analyze('def fail(value):\n return pickle.loads("text")\ndef view(request):\n fail(request.body)\n return pickle.loads(request.body)\n'))

    def test_72_type_proof_is_kept_outside_method_gap_list(self):
        result=self.analyze('def view(request):\n return pickle.loads(request.POST["state"])\n')
        self.assertTrue(result['type_evidence']);self.assertFalse(result['gaps'])
        self.assertTrue(all(row['source_sha256']==result['source_sha256']for row in result['type_evidence']))

    def test_73_closed_partial_summary_keeps_original_gap_not_duplicate_caller_gap(self):
        result=self.analyze('def load(req):\n try:return pickle.loads(base64.b64decode(req.cookies["state"]))\n except:return None\ndef view():\n return load(request)\n',FLASK)
        self.hit(result)
        self.assertTrue(any(row['reason']=='implicit_exception_entry_unknown'for row in result['gaps']))
        self.assertFalse(any(row['reason']=='e_summary_partial'for row in result['gaps']))
        self.assertTrue(any(row['reason']=='e_summary_partial'for row in result['coverage_limitations']))
        self.assertEqual(result['e_summary_evidence'][0]['processing_state'],'partial')

    def test_74_partial_return_does_not_become_precise_caller_input(self):
        result=self.analyze('def body(req):\n try:pickle.loads(req.data)\n except:pass\n return req.data\ndef view():\n return pickle.loads(body(request))\n',FLASK)
        # callee自身确有条件sink；调用者收到partial返回不得另报一个精确候选。
        self.assertEqual(len(result['candidates']),1,result)
        self.assertTrue(any(row['reason']=='deserialization_input_origin_unknown'for row in result['gaps']),result)
        self.assertTrue(any(row['reason']=='implicit_exception_entry_unknown'for row in result['gaps']),result)

    def test_75_unclosed_binding_gap_is_not_other_limit(self):
        result=self.analyze('def load(req):\n return pickle.loads(req.data)\ndef view():\n return load()\n',FLASK)
        self.assertFalse(result['candidates']);self.assertTrue(any(row['reason'].startswith('e_argument_')for row in result['gaps']),result)

    def test_76_E_file_argument_cannot_become_pure_summary(self):
        result=self.analyze('def load(stream):\n return pickle.load(stream)\ndef view(request):\n with open("state","rb") as stream:return load(stream)\n')
        self.limited(result)
        self.assertTrue(any(row['reason']=='e_function_effect_outside_pure_boundary'for row in result['gaps']))

    def test_77_E_attribute_write_cannot_disappear_at_boundary(self):
        result=self.analyze('def body(req):\n req.data=b"fixed"\n return req.data\ndef view():\n return pickle.loads(body(request))\n',FLASK)
        self.limited(result)
        self.assertFalse(result['e_summary_evidence'])

    def test_78_E_module_file_heap_cannot_be_borrowed_as_pure(self):
        result=self.analyze('stream=open("state","rb")\ndef load(req):\n return pickle.load(stream)\ndef view():\n return load(request)\n',FLASK)
        self.limited(result)
        self.assertTrue(any(row['reason']=='e_function_effect_outside_pure_boundary'for row in result['gaps']))


if __name__=='__main__':
    unittest.main(verbosity=2)
