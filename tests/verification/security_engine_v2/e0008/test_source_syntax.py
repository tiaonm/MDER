"""本增量维护源的语法解析，不导入完整RuleEngine或绕过原生版本门。"""
from pathlib import Path
import ast
import json
import unittest

SOURCES=('rules/bindings.py','rules/engine.py','rules/evidence.py','rules/capabilities.py','project/build.py',
         'rules/api_mutations.py','rules/path_effects.py','rules/usage_arguments.py','development/catalogue_i3.py')


class I3SourceSyntaxTests(unittest.TestCase):
    def test_all_nine_increment_sources_parse_without_import(self):
        root=Path(__file__).resolve().parents[4]/'src/security_engine'
        for relative in SOURCES:
            with self.subTest(source=relative): ast.parse((root/relative).read_text(encoding='utf-8-sig'))

    def test_original_native_material_is_data_only_and_python_syntax_valid(self):
        doc=json.loads((Path(__file__).parent/'native_cases.json').read_text(encoding='utf-8'))
        self.assertFalse(doc['independent_holdout']);self.assertFalse(doc['source_execution'])
        self.assertEqual(doc['execution_state'],'not_run_by_E')
        self.assertEqual(len(doc['cases']),doc['case_count']);self.assertEqual(len({c['id']for c in doc['cases']}),doc['case_count'])
        self.assertEqual({c['language']for c in doc['cases']},{'python','javascript'})
        for case in doc['cases']:
            self.assertTrue(case['expected_basis']);self.assertTrue(case['files'])
            for f in case['files']:
                self.assertFalse(f['path'].startswith('/'));self.assertNotIn('..',f['path'].split('/'))
                if case['language']=='python':ast.parse(f['text'])
