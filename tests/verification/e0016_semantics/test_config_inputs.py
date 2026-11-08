"""原创良性XML边界；只核纯事实投影，不打开文件/网络、不加载目标类。"""
from dataclasses import FrozenInstanceError
from hashlib import sha256
import unittest

from security_engine.rules.config_inputs import AuxiliaryConfig, ConfigInputError, parse_xml_fact


class CounterBudget:
    def __init__(self):
        self.polls = 0

    def poll(self):
        self.polls += 1


def auxiliary(text, path='settings/dispatch.xml'):
    raw = text.encode('utf-8') if type(text) is str else text
    return AuxiliaryConfig(path, raw, sha256(raw).hexdigest())


def document(body):
    return '<attacks>\n' + body + '\n</attacks>'


class ConfigInputsTests(unittest.TestCase):
    def assertReason(self, text, reason):
        with self.assertRaises(ConfigInputError) as caught:
            parse_xml_fact(auxiliary(text), CounterBudget())
        self.assertEqual(caught.exception.reason, reason)
        self.assertEqual(str(caught.exception), reason)

    def test_finite_text_selection_preserves_identity_original_order_and_lines(self):
        text = ('<?xml version="1.0"?>\n<attacks>\n'
                '<attack><title>First record</title>\n<class>PreviewRecord</class></attack>\n'
                '<attack><class>LocalReport</class><reference>https://docs.example.invalid/reference</reference>'
                '</attack>\n</attacks>')
        config, budget = auxiliary(text), CounterBudget()
        fact = parse_xml_fact(config, budget)
        self.assertEqual(fact.classes, ('PreviewRecord', 'LocalReport'))
        self.assertEqual((fact.logical_path, fact.sha256, fact.content_bytes),
                         (config.logical_path, config.sha256, len(config.content)))
        self.assertEqual([(r.start_line, r.end_line, r.attack_index) for r in fact.selections],
                         [(4, 4, 1), (5, 5, 2)])
        self.assertGreater(budget.polls, 0)

    def test_auxiliary_bytes_and_result_are_frozen_and_body_not_in_repr(self):
        config = auxiliary(document('<attack><class>PreviewRecord</class></attack>'))
        fact = parse_xml_fact(config, CounterBudget())
        self.assertNotIn('<attacks>', repr(config))
        with self.assertRaises(FrozenInstanceError):
            config.logical_path = 'changed.xml'
        with self.assertRaises(FrozenInstanceError):
            fact.selections = ()

    def test_non_class_descriptions_are_ignored_not_sources_or_targets(self):
        text = document('<attack><description>untrusted display &amp; escaped text</description>'
                        '<class>PreviewRecord</class><route>/display-only</route></attack>')
        fact = parse_xml_fact(auxiliary(text), CounterBudget())
        self.assertEqual(fact.classes, ('PreviewRecord',))
        self.assertFalse(hasattr(fact, 'sources'))
        self.assertFalse(hasattr(fact, 'targets'))

    def test_config_original_hash_is_required(self):
        raw = document('<attack><class>PreviewRecord</class></attack>').encode()
        with self.assertRaises(ConfigInputError) as caught:
            AuxiliaryConfig('settings/dispatch.xml', raw, '0' * 64)
        self.assertEqual(caught.exception.reason, 'config_identity_mismatch')

    def test_only_small_immutable_bytes_and_lowercase_sha_are_accepted(self):
        for raw, checksum, reason in ((b'', '0' * 64, 'config_size_limit'),
                                     (b'x' * 65537, '0' * 64, 'config_size_limit'),
                                     (bytearray(b'x'), sha256(b'x').hexdigest(), 'config_content_type'),
                                     (b'x', sha256(b'x').hexdigest().upper(), 'config_sha256_invalid')):
            with self.subTest(reason=reason):
                with self.assertRaises(ConfigInputError) as caught:
                    AuxiliaryConfig('settings/dispatch.xml', raw, checksum)
                self.assertEqual(caught.exception.reason, reason)

    def test_logical_path_is_not_a_filesystem_or_traversal_request(self):
        for path in ('/outside.xml', '../outside.xml', 'folder/../outside.xml', './inside.xml',
                     'C:/outside.xml', 'folder\\inside.xml', 'folder//inside.xml', '',
                     'folder/inside\n.xml', 'folder/\ud800.xml'):
            with self.subTest(path=path):
                with self.assertRaises(ConfigInputError) as caught:
                    auxiliary('<attacks/>', path)
                self.assertEqual(caught.exception.reason, 'config_logical_path_invalid')

    def test_doctype_or_entity_declarations_are_never_enabled(self):
        self.assertReason('<!DOCTYPE attacks><attacks><attack><class>PreviewRecord</class></attack></attacks>',
                          'xml_doctype_forbidden')
        self.assertReason('<!DOCTYPE attacks [<!ENTITY named "PreviewRecord">]>'
                          '<attacks><attack><class>&named;</class></attack></attacks>',
                          'xml_doctype_forbidden')

    def test_external_subset_and_namespaced_include_do_not_resolve(self):
        self.assertReason('<!DOCTYPE attacks SYSTEM "https://docs.example.invalid/config">'
                          '<attacks><attack><class>PreviewRecord</class></attack></attacks>',
                          'xml_doctype_forbidden')
        self.assertReason('<attacks xmlns:xi="http://www.w3.org/2001/XInclude">'
                          '<xi:include href="unread.xml"/></attacks>', 'xml_namespace_or_include_forbidden')

    def test_unknown_processing_instruction_is_not_an_external_loader(self):
        self.assertReason('<?xml-stylesheet href="unread.xml"?><attacks/>',
                          'xml_processing_instruction_forbidden')

    def test_duplicate_class_element_or_selection_fails_closed(self):
        self.assertReason(document('<attack><class>PreviewRecord</class><class>SecondRecord</class></attack>'),
                          'xml_class_duplicate')
        self.assertReason(document('<attack><class>PreviewRecord</class></attack>'
                                   '<attack><class>PreviewRecord</class></attack>'), 'xml_class_duplicate')

    def test_missing_nested_or_non_identifier_class_is_not_an_import_name(self):
        self.assertReason(document('<attack><description>No selector</description></attack>'), 'xml_class_missing')
        self.assertReason(document('<attack><class><name>PreviewRecord</name></class></attack>'), 'xml_class_structure')
        for value in ('', 'package.PreviewRecord', 'PreviewRecord()', '../PreviewRecord', 'Preview Record'):
            with self.subTest(value=value):
                self.assertReason(document('<attack><class>' + value + '</class></attack>'),
                                  'xml_class_identifier_invalid')

    def test_malformed_or_unrelated_xml_does_not_create_empty_success(self):
        self.assertReason('<attacks><attack>', 'xml_parse_failed')
        self.assertReason('<settings><attack><class>PreviewRecord</class></attack></settings>', 'xml_root_unsupported')
        self.assertReason('<attacks/>', 'xml_no_classes')
        self.assertReason('<attacks><class>PreviewRecord</class></attacks>', 'xml_class_structure')

    def test_structure_text_and_population_budgets_fail_closed(self):
        self.assertReason('<attacks>' + '<group>' * 16 + '</group>' * 16 + '</attacks>', 'xml_depth_limit')
        self.assertReason('<attacks>' + '<note/>' * 1024 + '</attacks>', 'xml_node_limit')
        self.assertReason(document('<attack><class>' + 'A' * 257 + '</class></attack>'), 'xml_class_text_limit')
        self.assertReason(document(''.join('<attack><class>Preview' + str(i) + '</class></attack>'
                                          for i in range(65))), 'xml_class_population')

    def test_budget_cancellation_is_not_swallowed_as_a_parse_error(self):
        class Cancelled(Exception):
            pass
        class CancelBudget:
            def poll(self):
                raise Cancelled('stop')
        with self.assertRaises(Cancelled):
            parse_xml_fact(auxiliary('<attacks/>'), CancelBudget())

    def test_untyped_input_and_missing_budget_are_rejected(self):
        with self.assertRaises(ConfigInputError) as caught:
            parse_xml_fact({'logical_path': 'settings/dispatch.xml'}, CounterBudget())
        self.assertEqual(caught.exception.reason, 'config_input_type')
        with self.assertRaises(ConfigInputError) as caught:
            parse_xml_fact(auxiliary('<attacks/>'), None)
        self.assertEqual(caught.exception.reason, 'config_budget_required')


if __name__ == '__main__':
    unittest.main()
