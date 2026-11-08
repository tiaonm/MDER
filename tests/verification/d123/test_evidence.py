"""D123证据命名与JUnit正负例；仅使用原创小文件，不运行原生、服务或模型。"""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import json
import unittest
import uuid
import xml.etree.ElementTree as ET

from verification.d123 import evidence

ROOT=Path(__file__).resolve().parents[3]


class EvidenceChecks(unittest.TestCase):
    def setUp(self):
        # 每项独立保留输入与实际输出，不覆盖旧失败，也不创建系统链接。
        self.root=ROOT/'runtime/d123/evidence-unit-inputs'/uuid.uuid4().hex
        self.root.mkdir(parents=True)
        self.body={'error':{'code':'INVALID_JSON','message':'需要JSON对象。'}}

    def negative(self,case='py-sql-wrapper',code='INVALID_JSON'):
        return evidence.save_negative(self.root,case,code,400,self.body)

    def junit(self,checks=None,errors=None,name='junit.xml'):
        target=self.root/name
        evidence.write_junit(target,checks if checks is not None else [],errors if errors is not None else [])
        return ET.parse(target).getroot()

    def flag_reparse(self,folder):
        original=Path.lstat
        def lstat(path,*args,**kwargs):
            row=original(path,*args,**kwargs)
            if Path(path)==folder:
                return SimpleNamespace(st_mode=row.st_mode,
                    st_file_attributes=getattr(row,'st_file_attributes',0)|1024)
            return row
        return patch.object(Path,'lstat',lstat)

    def test_save_json_preserves_unicode_object(self):
        target=self.root/'unicode.json';value={'项目':'原创小资料','items':[1,True,None]}
        evidence.save_json(target,value)
        self.assertEqual(json.loads(target.read_bytes()),value)

    def test_save_json_cannot_overwrite_existing_original(self):
        target=self.root/'original.json';original=b'{"unchanged":true}\n';target.write_bytes(original)
        with self.assertRaises(FileExistsError):evidence.save_json(target,{'new':True})
        self.assertEqual(target.read_bytes(),original)

    def test_save_json_rejects_nonfinite_values(self):
        target=self.root/'nan.json'
        with self.assertRaises(ValueError):evidence.save_json(target,{'value':float('nan')})
        self.assertFalse(target.exists())

    def test_two_projects_same_negative_code_have_distinct_paths(self):
        first=self.negative('py-sql-wrapper');before=first.read_bytes()
        second=self.negative('js-outbound-object-wrapper')
        self.assertNotEqual(first,second)
        self.assertEqual(first,self.root/'negative/py-sql-wrapper/INVALID_JSON.json')
        self.assertEqual(second,self.root/'negative/js-outbound-object-wrapper/INVALID_JSON.json')
        self.assertEqual(first.read_bytes(),before)
        self.assertEqual(json.loads(second.read_bytes()),{'status':400,'body':self.body})

    def test_two_negative_codes_same_project_have_distinct_paths(self):
        first=self.negative();second=self.negative(code='SECURITY_NATIVE_REVISION')
        self.assertNotEqual(first,second)
        self.assertTrue(first.is_file() and second.is_file())

    def test_duplicate_negative_in_same_project_is_not_overwritten(self):
        first=self.negative();before=first.read_bytes()
        with self.assertRaises(FileExistsError):self.negative()
        self.assertEqual(first.read_bytes(),before)

    def test_case_parent_traversal_rejected(self):
        with self.assertRaises(ValueError):self.negative('../outside')
        self.assertFalse((self.root.parent/'outside').exists())

    def test_case_absolute_windows_path_rejected(self):
        with self.assertRaises(ValueError):self.negative('C:/outside')

    def test_case_backslash_rejected(self):
        with self.assertRaises(ValueError):self.negative('folder\\case')

    def test_case_uppercase_rejected(self):
        with self.assertRaises(ValueError):self.negative('PY-SQL')

    def test_empty_case_rejected(self):
        with self.assertRaises(ValueError):self.negative('')

    def test_negative_code_cannot_add_subdirectory(self):
        with self.assertRaises(ValueError):self.negative(code='INVALID/JSON')

    def test_lowercase_negative_code_rejected(self):
        with self.assertRaises(ValueError):self.negative(code='invalid_json')

    def test_oversize_case_rejected(self):
        with self.assertRaises(ValueError):self.negative('a'*81)

    def test_negative_reparse_parent_rejected_before_output(self):
        folder=self.root/'negative';folder.mkdir()
        with self.flag_reparse(folder),self.assertRaises((ValueError,OSError)):
            self.negative()
        self.assertFalse((folder/'py-sql-wrapper/INVALID_JSON.json').exists())

    def test_save_json_reparse_parent_rejected_before_output(self):
        folder=self.root/'linked';folder.mkdir();target=folder/'case.json'
        with self.flag_reparse(folder),self.assertRaises((ValueError,OSError)):
            evidence.save_json(target,{'unchanged':True})
        self.assertFalse(target.exists())

    def test_junit_normal_checks_have_exact_counts(self):
        row=self.junit([{'name':'first','ok':True,'detail':None},{'name':'second','ok':True,'detail':None}])
        self.assertEqual(row.tag,'testsuite')
        self.assertEqual((int(row.attrib['tests']),int(row.attrib.get('failures','0')),int(row.attrib.get('errors','0'))),(2,0,0))
        self.assertEqual([case.attrib['name']for case in row.findall('testcase')],['first','second'])

    def test_junit_failed_check_is_recorded_as_failure(self):
        row=self.junit([{'name':'expected_candidate','ok':False,'detail':'ordinary mismatch'}])
        self.assertEqual(int(row.attrib['failures']),1)
        self.assertEqual(len(row.findall('testcase/failure')),1)
        self.assertIn('ordinary mismatch',row.find('testcase/failure').text)

    def test_junit_execution_exception_is_extra_error_case(self):
        checks=[{'name':'check-%02d'%i,'ok':True,'detail':None}for i in range(14)]
        row=self.junit(checks,[{'phase':'second-project','type':'FileExistsError','message':'evidence file already exists'}])
        self.assertEqual(int(row.attrib['tests']),15)
        self.assertEqual(int(row.attrib['errors']),1)
        self.assertEqual(int(row.attrib.get('failures','0')),0)
        self.assertEqual(len(row.findall('testcase/error')),1)
        self.assertEqual(len(row.findall('testcase')),15)

    def test_junit_exception_before_any_checks_is_not_zero_test_success(self):
        row=self.junit([], [{'phase':'setup','type':'ValueError','message':'ordinary setup refused'}])
        self.assertEqual(int(row.attrib['tests']),1)
        self.assertEqual(int(row.attrib['errors']),1)
        self.assertEqual(len(row.findall('testcase/error')),1)

    def test_junit_duplicate_check_names_are_rejected(self):
        target=self.root/'junit.xml'
        with self.assertRaises(ValueError):
            evidence.write_junit(target,[{'name':'same','ok':True,'detail':None},
                                         {'name':'same','ok':False,'detail':'different instance'}],[])
        self.assertFalse(target.exists())

    def test_junit_existing_original_cannot_be_overwritten(self):
        self.junit([{'name':'original','ok':True,'detail':None}]);path=self.root/'junit.xml';before=path.read_bytes()
        with self.assertRaises(FileExistsError):self.junit([],[])
        self.assertEqual(path.read_bytes(),before)

    def test_junit_xml_text_is_escaped_not_extra_markup(self):
        row=self.junit([{'name':'a < b & ordinary','ok':False,'detail':'text <ordinary> & tail'}],
                       [{'phase':'read','type':'ValueError','message':'text <details> & tail'}])
        self.assertEqual(row.find('testcase').attrib['name'],'a < b & ordinary')
        self.assertIn('text <ordinary> & tail',row.find('testcase/failure').text)
        self.assertIn('text <details> & tail',row.find('testcase/error').text)
        self.assertEqual(len(row.findall('.//ordinary')),0)

    def test_junit_does_not_rewrite_frozen_input_checks(self):
        checks=[{'name':'bound','ok':True,'detail':{'source':'original'}}]
        errors=[{'phase':'later','type':'ValueError','message':'ordinary error'}];before=deepcopy((checks,errors))
        self.junit(checks,errors)
        self.assertEqual((checks,errors),before)

    def test_junit_multiple_execution_errors_remain_distinct(self):
        row=self.junit([], [{'phase':'run','type':'ValueError','message':'first'},
                           {'phase':'cleanup','type':'RuntimeError','message':'second'}])
        self.assertEqual(int(row.attrib['tests']),2)
        self.assertEqual(int(row.attrib['errors']),2)
        self.assertEqual(len(row.findall('testcase/error')),2)


if __name__=='__main__':unittest.main()
