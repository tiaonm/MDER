# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Optional pure engineering checks. Authored, never run by the assistant.

Synthetic JSON is parser input, not an engine result or method acceptance.
No Docker/OSV/Semgrep, database, HTTP, target source execution or network.
"""
from copy import deepcopy
import json
from pathlib import Path
import unittest
from product_console.security import contracts as c, rule_pack
from product_console.security.adapters.semgrep import SemgrepAdapter
from product_console.security.semgrep_container import create_arguments
from product_console.security.semgrep_tool import IMAGE

ROOT=Path(__file__).resolve().parents[2]
SOURCE=b'import hashlib\nhashlib.md5(b"example")\n'
ENTRY={"path":"app.py","bytes":len(SOURCE),"sha256":c.digest(SOURCE),"language":"python"}


class SemgrepEngineeringTests(unittest.TestCase):
    def setUp(self):
        self.adapter=SemgrepAdapter(); self.pack=rule_pack.load(ROOT)
        self.spec=self.adapter.prepare({}, {"snapshot":{"files":[{k:v for k,v in ENTRY.items() if k!='language'}],"excluded":[]}})
        self.value={"version":"1.179.0","engine_requested":"OSS","results":[],"errors":[],"paths":{"scanned":["app.py"]}}

    def parse(self,value=None,exit_code=0,reader=None):
        return self.adapter.parse({"stdout":json.dumps(self.value if value is None else value).encode(),"exit_code":exit_code,
            "pack":self.pack,"spec":self.spec,"reader":reader or (lambda entry:SOURCE)})

    def finding(self):
        value=deepcopy(self.value)
        value['results']=[{'check_id':'PY.CRYPTO.WEAK-001','path':'app.py',
            'start':{'line':2,'col':1,'offset':15},'end':{'line':2,'col':24,'offset':38},
            'extra':{'message':'synthetic parser example','severity':'WARNING'}}]
        return value

    def test_pinned_pack_has_eight_original_models(self):
        self.assertEqual(len(self.pack['rules']),8)
        self.assertEqual(self.pack['origin'],'project-authored; no semgrep-rules files copied')

    def test_selects_both_languages_without_importing_source(self):
        js={'path':'app.js','bytes':1,'sha256':'a'*64}
        snapshot={'files':[{k:v for k,v in ENTRY.items() if k!='language'},js,{'path':'README.md','bytes':1,'sha256':'b'*64}],'excluded':[]}
        result=self.adapter.prepare({}, {'snapshot':snapshot})
        self.assertEqual([r['language'] for r in result['inputs']],['python','javascript'])
        self.assertEqual(result['unsupported_file_count'],1)

    def test_json_zero_is_only_selected_scope_not_project_safety(self):
        result=self.parse(); self.assertEqual(result['observation_count'],0)
        self.assertIn('零候选不等于项目安全',result['conclusion'])

    def test_nonzero_exit_cannot_become_zero_success(self):
        with self.assertRaises(ValueError): self.parse(exit_code=2)

    def test_unrecognized_version_rejected(self):
        value=deepcopy(self.value); value['version']='9.0.0'
        with self.assertRaises(ValueError): self.parse(value)

    def test_empty_scanned_set_rejected(self):
        value=deepcopy(self.value); value['paths']['scanned']=[]
        with self.assertRaises(ValueError): self.parse(value)

    def test_outside_path_rejected(self):
        value=deepcopy(self.value); value['paths']['scanned']=['/etc/passwd']
        with self.assertRaises(Exception): self.parse(value)

    def test_parse_errors_retain_partial_coverage(self):
        value=deepcopy(self.value); value['errors']=[{'type':'ParseError','message':'synthetic'}]
        self.assertEqual(self.parse(value)['analysis_state'],'selected_sources_partial')

    def test_candidate_retains_source_location_and_raw_reference(self):
        result=self.parse(self.finding()); item=result['observations'][0]
        self.assertEqual(item['classification'],'candidate_only')
        self.assertEqual(item['source']['sha256'],ENTRY['sha256'])
        self.assertEqual(item['raw_ref']['pointer'],'/results/0')

    def test_unknown_rule_rejected(self):
        value=self.finding(); value['results'][0]['check_id']='unregistered'
        with self.assertRaises(ValueError): self.parse(value)

    def test_changed_source_cannot_explain_finding(self):
        with self.assertRaises(ValueError): self.parse(self.finding(),reader=lambda e:b'changed')

    def test_container_uses_pinned_image_and_disabled_network(self):
        request={'id':'st-'+'1'*32,'workspace':'a'*64}
        args=create_arguments(request,ROOT/'runtime/d26/synthetic-not-created',self.adapter.arguments())
        for flag in ('--network=none','--read-only','--pull=never','--cap-drop=ALL','--user=65532:65532',IMAGE):
            self.assertIn(flag,args)
        self.assertNotIn('--autofix',args)


if __name__=='__main__': unittest.main(verbosity=2)
