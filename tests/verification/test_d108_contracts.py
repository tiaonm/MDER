# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Rule-stage engineering controls, explicitly separate from native acceptance."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
import sys

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT))
from engine_protocol.rules import RuleJob,RuleCandidate,RuleResult,digest,canonical,validate_span
from security_engine.rules.catalog import Catalogue
from product_console.security.native_adapter import NativeAdapter, validate_raw
from product_console.security import contracts as c,task_records as records
from product_console.security.catalog import default_registry
from product_console.security.native_reader import read

HOME=ROOT/'runtime/d108/rules-platform-20261103-v1'


class Contracts(unittest.TestCase):
    def setUp(self):
        self.directory=HOME/'smoke-03'
        self.job=json.loads((self.directory/'job/job.json').read_bytes())
        self.raw=json.loads((self.directory/'stdout.json').read_bytes())
        # Explicit legacy fixture mapping, not a rewrite of the retained job:
        # its actual B1 spans already carry this authored fixture project key.
        self.job['project_id']=self.raw['observations'][0]['sink_location']['span']['project_id']
        self.spec={**{k:self.job[k] for k in ('composition_sha256','rule_pack_sha256','model_pack_sha256','selected_rules')},
            'inputs':self.job['files'],'adapter_version':'native-source-adapter/0.1.0-rc1',
            'unsupported_file_count':0,'excluded_count':0,'gaps':[],'project_id':self.job['project_id']}
        self.request={'id':self.job['task_id'],'workspace':self.job['workspace'],
            'snapshot':{'id':self.job['snapshot_id']},'specification':self.spec,'plan_sha256':'a'*64}
        self.rulepack=json.loads((ROOT/'rules/native-source/0.1.0-rc1/rules.json').read_bytes())
        self.modelpack=json.loads((ROOT/'rules/native-source/0.1.0-rc1/models.json').read_bytes())

    def check(self,raw=None,spec=None):
        return validate_raw(raw or self.raw,spec or self.spec,
            lambda e:(self.directory/'job/source'/e['path']).read_bytes(),
            task_id=self.request['id'],workspace=self.request['workspace'],snapshot_id=self.request['snapshot']['id'])

    def test_01_job_closed(self):self.assertEqual(RuleJob.parse(self.job).task_id,self.job['task_id'])
    def test_02_job_unknown(self):
        v=deepcopy(self.job);v['extra']=True
        with self.assertRaises(ValueError):RuleJob.parse(v)
    def test_03_job_no_execution(self):
        v=deepcopy(self.job);v['source_execution']=True
        with self.assertRaises(ValueError):RuleJob.parse(v)
    def test_04_job_path_traversal(self):
        v=deepcopy(self.job);v['files'][0]['path']='../secret.py'
        with self.assertRaises(ValueError):RuleJob.parse(v)
    def test_05_job_duplicate_file(self):
        v=deepcopy(self.job);v['files'].append(deepcopy(v['files'][0]))
        with self.assertRaises(ValueError):RuleJob.parse(v)
    def test_06_job_wrong_size_type(self):
        v=deepcopy(self.job);v['files'][0]['bytes']=True
        with self.assertRaises(ValueError):RuleJob.parse(v)
    def test_07_job_duplicate_rule(self):
        v=deepcopy(self.job);v['selected_rules']*=2
        with self.assertRaises(ValueError):RuleJob.parse(v)
    def test_08_catalog(self):self.assertEqual(len(Catalogue.parse(self.rulepack,self.modelpack).rules),8)
    def test_09_catalog_duplicate_model(self):
        v=deepcopy(self.modelpack);v['models'].append(v['models'][0])
        with self.assertRaises(ValueError):Catalogue.parse(self.rulepack,v)
    def test_10_catalog_unknown_rule(self):
        v=deepcopy(self.modelpack);v['models'][0]['rule']='native.missing'
        with self.assertRaises(ValueError):Catalogue.parse(self.rulepack,v)
    def test_11_catalog_no_code(self):
        v=deepcopy(self.modelpack);v['models'][0]['exec']='something'
        with self.assertRaises(ValueError):Catalogue.parse(self.rulepack,v)
    def test_12_catalog_argument(self):
        v=deepcopy(self.modelpack);v['models'][0]['argument']=-1
        with self.assertRaises(ValueError):Catalogue.parse(self.rulepack,v)
    def test_13_raw_actual_native(self):self.assertEqual(len(self.check()['observations']),2)
    def test_14_raw_cross_workspace(self):
        v=deepcopy(self.raw);v['workspace']='other'
        with self.assertRaises(ValueError):self.check(v)
    def test_15_raw_cross_snapshot(self):
        v=deepcopy(self.raw);v['snapshot_id']='other'
        with self.assertRaises(ValueError):self.check(v)
    def test_16_raw_pack_changed(self):
        v=deepcopy(self.raw);v['model_pack_sha256']='0'*64
        with self.assertRaises(ValueError):self.check(v)
    def test_17_raw_cannot_confirm(self):
        v=deepcopy(self.raw);v['observations'][0]['classification']='confirmed'
        with self.assertRaises(ValueError):self.check(v)
    def test_18_raw_runtime_trace(self):
        v=deepcopy(self.raw);v['observations'][0]['evidence']['runtime_trace']=True
        with self.assertRaises(ValueError):self.check(v)
    def test_19_raw_source_span(self):
        v=deepcopy(self.raw);v['observations'][0]['sink_location']['span']['start_byte']+=1
        with self.assertRaises(ValueError):self.check(v)
    def test_20_raw_source_hash(self):
        v=deepcopy(self.raw);v['observations'][0]['sink_location']['sha256']='0'*64
        with self.assertRaises(ValueError):self.check(v)
    def test_21_raw_missing_coverage(self):
        v=deepcopy(self.raw);v['coverage'].pop()
        with self.assertRaises(ValueError):self.check(v)
    def test_22_raw_count(self):
        v=deepcopy(self.raw);v['observation_count']=0
        with self.assertRaises(ValueError):self.check(v)
    def test_23_raw_path_cycle(self):
        v=deepcopy(self.raw);p=v['observations'][0]['evidence']['paths'][0];p.append(p[0])
        with self.assertRaises(ValueError):self.check(v)
    def test_24_raw_fingerprint(self):
        v=deepcopy(self.raw);v['observations'][0]['fingerprint']='0'*64
        with self.assertRaises(ValueError):self.check(v)
    def test_25_raw_unknown_rule(self):
        v=deepcopy(self.raw);v['observations'][0]['rule_id']='native.missing'
        with self.assertRaises(ValueError):self.check(v)
    def test_26_raw_cancel(self):
        v=deepcopy(self.raw);v['control_stop']='cancelled'
        with self.assertRaises(ValueError):self.check(v)
    def test_27_adapter_count(self):
        result=NativeAdapter().parse({'stdout':(self.directory/'stdout.json').read_bytes(),'request':self.request,
            'reader':lambda e:(self.directory/'job/source'/e['path']).read_bytes()})
        self.assertEqual(result['observation_count'],2);self.assertEqual(result['engine'],'native-sast')
    def test_28_bom_crlf(self):
        raw=b'\xef\xbb\xbf# \xe4\xb8\xad\r\nx\r\n';entry={'path':'x.py','bytes':len(raw),'sha256':digest(raw)}
        span={'schema':'se.source_span/1','path':'x.py','file_sha256':digest(raw),'start_byte':10,'end_byte':11,
            'start_line':2,'end_line':2,'start_column_byte':0,'end_column_byte':1,'protocol_version':'1.0.0-rc1',
            'workspace_id':'w.unit','project_id':'p.unit','snapshot_id':'s.unit'}
        # First line has 3 BOM + 2 comment + 3 UTF8 + 2 CRLF bytes.
        self.assertEqual(validate_span(span,entry,raw),span)
    def test_29_empty_span(self):
        entry={'path':'x.py','bytes':1,'sha256':digest(b'x')};span={'schema':'se.source_span/1','path':'x.py','file_sha256':entry['sha256'],'start_byte':0,'end_byte':0}
        with self.assertRaises(ValueError):validate_span(span,entry,b'x')
    def test_30_registry_separate(self):
        registry=default_registry();self.assertEqual([r['id']for r in registry.describe()],['osv-scanner','semgrep-ce','native-sast'])
    def test_31_old_reader_preserved(self):
        from product_console.security.observation_readers import READERS
        self.assertEqual(READERS['security-osv-task-request/v1'].engine,'osv-scanner')
        self.assertEqual(READERS['security-semgrep-task-request/v1'].engine,'semgrep-ce')
        self.assertEqual(READERS['security-native-task-request/v1'].engine,'native-sast')
    def test_32_canonical_reordering(self):self.assertEqual(digest({'b':1,'a':2}),digest({'a':2,'b':1}))
    def test_33_candidate_closed(self):
        v=deepcopy(self.raw['observations'][0]);v['executed']=True
        with self.assertRaises(ValueError):RuleCandidate.parse(v)
    def test_34_result_closed(self):
        v=deepcopy(self.raw);v['fallback']=True
        with self.assertRaises(ValueError):RuleResult.parse(v)
    def test_35_immutable_transport(self):
        record=RuleResult.parse(self.raw);copy=record.as_dict();copy['observations'].clear()
        self.assertEqual(len(record.as_dict()['observations']),2)
    def test_36_unhashable_selection_rejected(self):
        v=deepcopy(self.job);v['selected_rules']=[{}]
        with self.assertRaises(ValueError):RuleJob.parse(v)
    def test_37_project_required(self):
        v=deepcopy(self.job);v.pop('project_id')
        with self.assertRaises(ValueError):RuleJob.parse(v)
    def test_38_actual_project_binding(self):
        v=deepcopy(self.raw);v['observations'][0]['sink_location']['span']['project_id']='wrong-project'
        with self.assertRaises(ValueError):self.check(v)


if __name__=='__main__':unittest.main()
