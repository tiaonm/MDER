"""维护闭环登记正负例；只用原创小材料，不把它们当项目漏洞或独立效果。"""
from pathlib import Path
from copy import deepcopy
import hashlib,importlib.util,json,unittest,uuid
from unittest.mock import patch
from types import SimpleNamespace
import stat
ROOT=Path(__file__).resolve().parents[3]
SPEC=importlib.util.spec_from_file_location('d121_diagnostics',ROOT/'tools/maintenance/diagnostics.py')
module=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(module)
class DiagnosticChecks(unittest.TestCase):
    def setUp(self):
        self.root=ROOT/'runtime/d121/diagnostic-unit-inputs'/uuid.uuid4().hex;self.root.mkdir(parents=True)
        self.write('oracle.txt',b'fixed expected bytes\n');self.write('failure.log',b'key failure\n');self.write('final.log',b'actual fixture final\n')
        self.write('scope.json',b'{"methods":["fixture-a"],"resources":"unchanged"}')
        self.write('runtime/d999/run1/execution-copy/payload.bin',b'fixture bytes')
        refs=[module.ref(self.root,'oracle.txt')]
        self.failed={'schema':'workspace-maintenance-run/1','passed':False,'resources_released':True,
            'scope_inputs':[module.ref(self.root,'scope.json')],
            'scope_sha256':module.sha(module.encoded([module.ref(self.root,'scope.json')])),
            'oracle_inputs':refs,'oracle_sha256':module.sha(module.encoded(refs)),
            'evidence':[module.ref(self.root,'failure.log')]}
        self.fixed={**deepcopy(self.failed),'passed':True,'evidence':[module.ref(self.root,'final.log')]}
        self.freeze()
    def write(self,name,raw):
        p=self.root/name;p.parent.mkdir(parents=True,exist_ok=True);p.write_bytes(raw)
    def freeze(self):
        self.write('failed.json',module.encoded(self.failed));self.write('fixed.json',module.encoded(self.fixed))
    def register(self):return module.register_resolution(self.root,'issue-1',['failed.json'],'fixed.json',['failure.log'],['runtime/d999/run1/execution-copy'])
    def test_no_registration_does_not_infer_failure_closed(self):self.assertEqual(module.resolved_units(self.root),[])
    def test_same_scope_and_oracle_register_one_group(self):
        self.register();self.assertEqual(len(module.resolved_units(self.root)),1)
    def test_scope_difference_blocks_closure(self):
        self.fixed['scope_sha256']='b'*64;self.freeze()
        with self.assertRaises(ValueError):self.register()
    def test_changed_oracle_rejected(self):
        self.write('oracle.txt',b'changed expected\n')
        with self.assertRaises(ValueError):self.register()
    def test_no_final_pass_rejected(self):
        self.fixed['passed']=False;self.freeze()
        with self.assertRaises(ValueError):self.register()
    def test_resource_not_released_rejected(self):
        self.failed['resources_released']=False;self.freeze()
        with self.assertRaises(ValueError):self.register()
    def test_no_key_failure_rejected(self):
        with self.assertRaises(ValueError):module.register_resolution(self.root,'issue-1',['failed.json'],'fixed.json',[],[])
    def test_evidence_changed_rejected(self):
        self.write('failure.log',b'new unrelated bytes')
        with self.assertRaises(ValueError):self.register()
    def test_cannot_recycle_key_failure_parent(self):
        with self.assertRaises(ValueError):module.register_resolution(self.root,'issue-1',['failed.json'],'fixed.json',['runtime/d999/run1/execution-copy/payload.bin'],['runtime/d999/run1/execution-copy'])
    def test_final_changed_after_closure_is_held(self):
        self.register();self.write('fixed.json',b'{}')
        with self.assertRaises(ValueError):module.resolved_units(self.root)
    def test_repeated_same_resolution_is_idempotent(self):
        self.assertEqual(self.register(),self.register())
    def test_non_runtime_code_not_recyclable(self):
        with self.assertRaises(ValueError):module.register_resolution(self.root,'issue-1',['failed.json'],'fixed.json',['failure.log'],['src/product_console'])
    def test_duplicate_json_key_cannot_select_later_pass(self):
        raw=module.encoded(self.fixed).decode('utf8').replace('"passed":true','"passed":false,"passed":true')
        self.write('fixed.json',raw.encode('utf8'))
        with self.assertRaises(ValueError):self.register()
    def test_json_list_not_run_object(self):
        self.write('fixed.json',b'[]')
        with self.assertRaises(ValueError):self.register()
    def test_nan_metadata_rejected(self):
        self.write('fixed.json',b'{"schema":NaN}')
        with self.assertRaises(ValueError):self.register()
    def test_parent_traversal_rejected_before_registration(self):
        with self.assertRaises(ValueError):module.register_resolution(self.root,'issue-1',['failed.json'],'fixed.json',['failure.log'],['runtime/d999/run1/../execution-copy'])
    def test_backslash_alias_rejected(self):
        with self.assertRaises(ValueError):module.ref(self.root,'runtime\\d999\\run1\\execution-copy\\payload.bin')
    def test_windows_absolute_reference_rejected(self):
        with self.assertRaises(ValueError):module.ref(self.root,'C:/Windows/file.log')
    def test_trailing_dot_alias_rejected(self):
        with self.assertRaises(ValueError):module.ref(self.root,'failure.log.')
    def test_control_character_reference_rejected(self):
        with self.assertRaises(ValueError):module.ref(self.root,'failure.log\n')
    def test_device_alias_rejected(self):
        with self.assertRaises(ValueError):module.ref(self.root,'NUL.txt')
    def test_duplicate_oracle_path_case_rejected(self):
        self.fixed['oracle_inputs'] += [dict(self.fixed['oracle_inputs'][0],path='ORACLE.TXT')]
        self.fixed['oracle_sha256']=module.sha(module.encoded(self.fixed['oracle_inputs']));self.freeze()
        with self.assertRaises(ValueError):self.register()
    def test_boolean_size_not_integer_evidence(self):
        self.fixed['evidence'][0]['bytes']=True;self.freeze()
        with self.assertRaises(ValueError):self.register()
    def test_scope_digest_requires_string(self):
        self.fixed['scope_sha256']=42;self.freeze()
        with self.assertRaises(ValueError):self.register()
    def test_same_declared_scope_without_actual_inputs_rejected(self):
        del self.fixed['scope_inputs'];self.freeze()
        with self.assertRaises(ValueError):self.register()
    def test_scope_original_bytes_change_rejected(self):
        self.write('scope.json',b'{"methods":["different"]}')
        with self.assertRaises(ValueError):self.register()
    def test_weakened_criteria_metadata_rejected(self):
        self.fixed['criteria_weakened']=True;self.freeze()
        with self.assertRaises(ValueError):self.register()
    def test_arbitrary_retained_file_cannot_replace_failure(self):
        with self.assertRaises(ValueError):module.register_resolution(self.root,'issue-1',['failed.json'],'fixed.json',['oracle.txt'],['runtime/d999/run1/execution-copy'])
    def test_case_insensitive_key_failure_parent_protected(self):
        self.write('runtime/d999/run1/Execution-Copy/failure.log',b'case-bound failure')
        name='runtime/d999/run1/Execution-Copy/failure.log'
        self.failed['evidence']=[module.ref(self.root,name)];self.freeze()
        with self.assertRaises(ValueError):module.register_resolution(self.root,'issue-1',['failed.json'],'fixed.json',[name],['runtime/d999/run1/execution-copy'])
    def test_final_evidence_cannot_be_recycled(self):
        name='runtime/d999/run1/execution-copy/final.log';self.write(name,b'final evidence')
        self.fixed['evidence']=[module.ref(self.root,name)];self.freeze()
        with self.assertRaises(ValueError):self.register()
    def test_oracle_parent_cannot_be_recycled(self):
        name='runtime/d999/run1/execution-copy/oracle.txt';self.write(name,b'original oracle')
        refs=[module.ref(self.root,name)]
        for run in (self.failed,self.fixed):run['oracle_inputs']=refs;run['oracle_sha256']=module.sha(module.encoded(refs))
        self.freeze()
        with self.assertRaises(ValueError):self.register()
    def test_overlapping_recyclable_units_rejected(self):
        with self.assertRaises(ValueError):module.register_resolution(self.root,'issue-1',['failed.json'],'fixed.json',['failure.log'],['runtime/d999/run1/execution-copy','runtime/d999/run1/execution-copy/payload.bin'])
    def test_duplicate_recyclable_case_alias_rejected(self):
        with self.assertRaises(ValueError):module.register_resolution(self.root,'issue-1',['failed.json'],'fixed.json',['failure.log'],['runtime/d999/run1/execution-copy','runtime/d999/run1/EXECUTION-COPY'])
    def test_symbolic_link_path_rejected(self):
        # Windows无开发者模式时不能创建symlink；直接覆盖lstat观察值核拒绝分支。
        with patch.object(Path,'lstat',return_value=SimpleNamespace(st_mode=stat.S_IFLNK,st_file_attributes=0)):
            with self.assertRaises(ValueError):module.ref(self.root,'failure.log')
    def test_windows_reparse_path_rejected(self):
        with patch.object(Path,'lstat',return_value=SimpleNamespace(st_mode=stat.S_IFREG,st_file_attributes=1024)):
            with self.assertRaises(ValueError):module.ref(self.root,'failure.log')
    def test_resolution_modified_cannot_weaken_flags(self):
        self.register();p=next((self.root/'runtime/maintenance/resolutions').glob('*.json'))
        data=json.loads(p.read_bytes());data['criteria_weakened']=True;p.write_bytes(module.encoded(data))
        with self.assertRaises(ValueError):module.resolved_units(self.root)
    def test_resolution_content_address_not_declarative(self):
        self.register();p=next((self.root/'runtime/maintenance/resolutions').glob('*.json'))
        data=json.loads(p.read_bytes());data['issue_id']='other';p.write_bytes(module.encoded(data))
        with self.assertRaises(ValueError):module.resolved_units(self.root)
    def test_resolution_duplicate_json_key_rejected(self):
        self.register();p=next((self.root/'runtime/maintenance/resolutions').glob('*.json'))
        raw=p.read_text('utf8').replace('"criteria_weakened":false','"criteria_weakened":true,"criteria_weakened":false');p.write_text(raw,'utf8')
        with self.assertRaises(ValueError):module.resolved_units(self.root)
    def test_final_evidence_change_holds_resolution(self):
        self.register();self.write('final.log',b'different evidence')
        with self.assertRaises(ValueError):module.resolved_units(self.root)
    def test_protected_graph_includes_full_proof_closure(self):
        self.register();names={row['path']for row in module.protected_refs(self.root)}
        self.assertTrue({'failed.json','fixed.json','scope.json','oracle.txt','failure.log','final.log'}.issubset(names))
        self.assertTrue(any(name.startswith('runtime/maintenance/resolutions/')for name in names))
        self.assertNotIn('runtime/d999/run1/execution-copy/payload.bin',names)
