# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D42 contracts authored only. No execution claimed; fake text is a parser fixture."""
import copy
import json
from pathlib import Path
import unittest
from unittest.mock import patch
from types import SimpleNamespace

from product_console.security import contracts as c, rule_pack, sql_rule_pack
from product_console.security import process_crypto_rule_pack as pack, calibration_datasets as datasets
from product_console.security.adapters.process_crypto import ProcessCryptoAdapter, selection
from product_console.security.adapters.python_sql_text import PythonSQLStreamAdapter
from product_console.security.semgrep_tasks import SemgrepTasks
from product_console.security.observation_readers import READERS
from product_console.security.process_crypto_evidence import evidence
from product_console.security.calibrations import compare

ROOT=Path(__file__).resolve().parents[2]

def detail(ident='python-process-crypto-models-v1'):
    ds=datasets.load(ROOT,ident)
    return {'snapshot':{'id':'ss-'+'1'*32,'source_sha256':'a'*64,'selection_sha256':'b'*64,
        'files':ds['source_files'],'excluded':[],'calibration':{'dataset_id':ident,'dataset_sha256':ds['sha256']}},
        'plan':{'sha256':'c'*64}}

# Manually-authored adapter fixture, never a real engine receipt.
SOURCE=b'value = external\ncommand = value\ncall(command)\n'
ROW={'source':{'path':'fixture.py','bytes':len(SOURCE),'sha256':c.digest(SOURCE)},
     'rule_id':pack.NEW_IDS[1],'start':{'line':3}}
TEXT=('fixture.py\n  ❯❱ '+pack.NEW_IDS[1]+'\n    3┆ call(command)\n'
      'Taint comes from:\n    1┆ value = external\n'
      'Taint flows through these intermediate variables:\n    2┆ command = value\n'
      'This is how taint reaches the sink:\n    3┆ call(command)\n').encode()

class ProcessCryptoContracts(unittest.TestCase):
    def test_original_packs_remain_original_bytes(self):
        self.assertEqual(rule_pack.load(ROOT)['id'],'security-baseline/0.1.0')
        self.assertEqual(sql_rule_pack.load(ROOT)['id'],'python-sql-flow/0.1.0-rc1')
        self.assertEqual((pack.folder(ROOT)/'sql.json').read_bytes(),(sql_rule_pack.folder(ROOT)/'rules.json').read_bytes())
        self.assertEqual((pack.folder(ROOT)/'baseline.json').read_bytes(),(sql_rule_pack.folder(ROOT)/'baseline.json').read_bytes())

    def test_binding_is_not_runtime_authorization(self):
        value=pack.binding(ROOT)
        self.assertFalse(value['execution_authorized'])
        self.assertEqual(value['rule_pack']['sha256'],pack.SHA256)
        self.assertTrue(value['adapter_files'])
        self.assertEqual(len(value['model_files']),24)

    def test_closed_configs_and_non_default_pack(self):
        manifest=pack.load(ROOT)
        self.assertFalse(manifest['default'])
        self.assertEqual(len(manifest['rules']),13)
        self.assertEqual(manifest['new_rule_ids'],pack.NEW_IDS)
        for ident,configs in pack.CONFIGS.items():
            adapter,value,digest=selection(ROOT,detail(ident))
            self.assertEqual(value['specification']['active_configs'],configs)
            self.assertEqual(digest,c.digest(c.encoded(value)))
            self.assertFalse(value['execution_enabled'])
            self.assertIn('--text-output=/dev/stderr',adapter.arguments())
            self.assertNotIn('--pro',adapter.arguments())

    def test_model_count_and_predeclared_oracles(self):
        ds=datasets.load(ROOT,'python-process-crypto-models-v1')
        self.assertEqual(len(ds['cases']),24)
        self.assertEqual(sum(x['expected'] for x in ds['cases']),10)
        self.assertEqual(len(ds['source_files']),24)
        for row in ds['source_files']:
            text=datasets.read_source(ROOT,ds,row).decode()
            self.assertNotIn('__main__',text)
            self.assertIn('never import or execute',text)

    def test_old28_labels_sources_and_order_not_mutated(self):
        old=datasets.load(ROOT,'python-sql-regression-v1');new=datasets.load(ROOT,'python-process-crypto-regression-v1')
        self.assertEqual(old['source_files'],new['source_files'])
        for a,b in zip(old['cases'],new['cases']):
            self.assertEqual({k:v for k,v in a.items() if k!='rule_ids'},{k:v for k,v in b.items() if k!='rule_ids'})
            self.assertTrue(set(a['rule_ids'])<=set(b['rule_ids']))

    def test_sql16_and_original16_are_separate(self):
        sql=datasets.load(ROOT,'python-process-crypto-sql-compat-v1')
        cumulative=datasets.load(ROOT,'python-process-crypto-regression-v1')
        self.assertEqual((len(sql['cases']),sum(x['expected'] for x in sql['cases'])),(16,4))
        original=[x for x in cumulative['cases'] if x['stratum']=='declared-model-patterns']
        self.assertEqual((len(original),sum(x['expected'] for x in original)),(16,8))

    def test_eight_unit_source_and_negative_denominator(self):
        ds=datasets.load(ROOT,'owasp-python-process-crypto-eight-v1')
        self.assertEqual(len(ds['cases']),8)
        self.assertEqual(sum(x['expected'] for x in ds['cases']),4)

    def test_selection_has_no_process_side_effect(self):
        with patch('subprocess.Popen',side_effect=AssertionError('selection must not launch')):
            selection(ROOT,detail())

    def test_reject_foreign_old_dataset(self):
        with self.assertRaises(Exception):selection(ROOT,detail('python-sql-models-v1'))

    def test_reject_changed_source_hash(self):
        bad=detail();bad['snapshot']['files']=copy.deepcopy(bad['snapshot']['files']);bad['snapshot']['files'][0]['sha256']='0'*64
        with self.assertRaises(Exception):selection(ROOT,bad)

    def test_reject_changed_dataset_hash(self):
        bad=detail();bad['snapshot']['calibration']['dataset_sha256']='0'*64
        with self.assertRaises(Exception):selection(ROOT,bad)

    def test_reject_excluded_or_missing_source(self):
        for key in ('excluded','files'):
            bad=detail()
            if key=='files':bad['snapshot']['files']=bad['snapshot']['files'][:-1]
            else:bad['snapshot']['excluded']=[{'path':'unapproved.py'}]
            with self.assertRaises(Exception):selection(ROOT,bad)

    def test_reject_changed_config_or_adapter_or_rule_digest(self):
        adapter,selected,_=selection(ROOT,detail())
        for k,v in [('active_configs',['rules.json','baseline.json']),('adapter_version','semgrep-sql-adapter/v4'),
                    ('binding_sha256','0'*64),('rule_pack_sha256','0'*64),('dataset_sha256','0'*64),
                    ('image_id','other-image'),('identity_policy','other-policy'),('limits',{'cpus':99})]:
            bad=copy.deepcopy(selected['specification']);bad[k]=v
            with self.assertRaises(ValueError):SemgrepTasks.components(bad)

    def test_reject_unknown_dataset_in_new_schema(self):
        adapter,selected,_=selection(ROOT,detail());bad=copy.deepcopy(selected['specification']);bad['dataset_id']='not-a-dataset'
        with self.assertRaises(ValueError):SemgrepTasks.components(bad)

    def test_v5_request_missing_fields_is_rejected_before_io(self):
        manager=SemgrepTasks(SimpleNamespace(root=ROOT,store=None,server=None))
        with self.assertRaises(Exception):manager.admit({'schema':'security-run-request/v5'},'fixture')

    def test_v5_candidate_confirmation_cannot_be_inherited(self):
        manager=SemgrepTasks(SimpleNamespace(root=ROOT,store=None,server=None))
        payload={'schema':'security-run-request/v5','snapshot_id':'ss-'+'1'*32,
            'expected_plan_sha256':'c'*64,'expected_image_id':'fixture','expected_rule_pack_sha256':pack.SHA256,
            'engines':['semgrep-ce'],'local_confirmed':True,'candidate_confirmed':False,'rule_pack':pack.ID,
            'expected_selection_sha256':'d'*64,'expected_binding_sha256':pack.BINDING_SHA256}
        with patch('product_console.security.semgrep_tasks.SecurityProjects') as projects:
            projects.return_value.detail.return_value=detail()
            with self.assertRaises(Exception):manager.admit(payload,'fixture')

    def test_v4_cannot_select_new_package(self):
        manager=SemgrepTasks(SimpleNamespace(root=ROOT,store=None,server=None))
        payload={'schema':'security-run-request/v4','snapshot_id':'ss-'+'1'*32,
            'expected_plan_sha256':'c'*64,'expected_image_id':'fixture','expected_rule_pack_sha256':pack.SHA256,
            'engines':['semgrep-ce'],'local_confirmed':True,'candidate_confirmed':True,'rule_pack':pack.ID,
            'expected_selection_sha256':'d'*64,'expected_binding_sha256':pack.BINDING_SHA256}
        with patch('product_console.security.semgrep_tasks.SecurityProjects') as projects:
            projects.return_value.detail.return_value=detail()
            with self.assertRaises(Exception):manager.admit(payload,'fixture')

    def test_default_request_cannot_fallback_for_new_dataset(self):
        manager=SemgrepTasks(SimpleNamespace(root=ROOT,store=None,server=None))
        payload={'schema':'security-run-request/v3','snapshot_id':'ss-'+'1'*32,
            'expected_plan_sha256':'c'*64,'expected_image_id':'fixture','expected_rule_pack_sha256':rule_pack.SHA256,
            'engines':['semgrep-ce'],'local_confirmed':True}
        with patch('product_console.security.semgrep_tasks.SecurityProjects') as projects:
            projects.return_value.detail.return_value=detail()
            with self.assertRaises(Exception):manager.admit(payload,'fixture')

    def test_v4_old_dispatch_is_not_reinterpreted(self):
        spec=PythonSQLStreamAdapter().prepare({},detail('python-sql-models-v1'))
        self.assertIs(SemgrepTasks.components(spec)[1],sql_rule_pack)
        self.assertIsNot(READERS['security-semgrep-task-request/v5'].read,READERS['security-semgrep-task-request/v4'].read)

    def test_mismatched_pack_file_is_rejected(self):
        original=pack.SHA256
        with patch.object(pack,'SHA256','0'*64):
            with self.assertRaisesRegex(ValueError,'MANIFEST_CHANGED'):pack.load(ROOT)
        self.assertEqual(pack.SHA256,original)

    def test_mismatched_binding_is_rejected(self):
        with patch.object(pack,'BINDING_SHA256','0'*64):
            with self.assertRaisesRegex(ValueError,'BINDING_CHANGED'):pack.binding(ROOT)

    def test_rules_not_tied_to_benchmark_names_or_labels(self):
        rules=(pack.folder(ROOT)/'rules.json').read_text()
        for text in ('BenchmarkTest','expectedresults','keyB-29039','00165','00166','00054'):
            self.assertNotIn(text,rules)

    def test_real_byte_span_not_synthetic_path(self):
        item=evidence(TEXT,[ROW],lambda e:SOURCE,pack.load(ROOT))[0]
        self.assertEqual(item['dataflow_evidence']['state'],'engine_provided')
        span=item['dataflow_evidence']['raw_ref']['byte_range']
        self.assertIn(b'Taint comes from:',TEXT[span['start']:span['end']])
        self.assertEqual(item['model_origin']['kind'],'rule_model_association_not_engine_trace')

    def test_missing_trace_is_not_promoted(self):
        short=('fixture.py\n ❯❱ '+ROW['rule_id']+'\n3┆ call(command)\n').encode()
        self.assertEqual(evidence(short,[ROW],lambda e:SOURCE,pack.load(ROOT))[0]['dataflow_evidence']['state'],'not_provided')

    def test_changed_source_or_snippet_is_rejected(self):
        with self.assertRaisesRegex(ValueError,'SOURCE_BYTES'):evidence(TEXT,[ROW],lambda e:SOURCE+b' ',pack.load(ROOT))
        with self.assertRaisesRegex(ValueError,'SNIPPET'):evidence(TEXT.replace(b'command = value',b'command = other'),[ROW],lambda e:SOURCE,pack.load(ROOT))

    def test_wrong_rule_text_and_ansi_rejected(self):
        with self.assertRaises(ValueError):evidence(TEXT.replace(ROW['rule_id'].encode(),pack.NEW_IDS[0].encode()),[ROW],lambda e:SOURCE,pack.load(ROOT))
        with self.assertRaisesRegex(ValueError,'ANSI'):evidence(b'\x1b[1m'+TEXT,[ROW],lambda e:SOURCE,pack.load(ROOT))

    def test_crypto_pattern_does_not_require_taint_or_confirm_use(self):
        row=copy.deepcopy(ROW);row['rule_id']=pack.NEW_IDS[2]
        short=('fixture.py\n ❯❱ '+row['rule_id']+'\n3┆ call(command)\n').encode()
        item=evidence(short,[row],lambda e:SOURCE,pack.load(ROOT))[0]
        self.assertEqual(item['dataflow_evidence']['state'],'pattern_only_no_trace_required')
        self.assertTrue(item['usage_review']['declaration_is_not_verdict'])

    def test_missing_process_trace_means_unassessable_not_TP(self):
        ds=datasets.load(ROOT,'python-process-crypto-models-v1');case=next(x for x in ds['cases'] if x['id']=='d41-p01')
        selected={x['path'] for x in ds['source_files']}
        run={'tool_errors':[],'unscanned_files':[],'skipped_rules':[]}
        obs={'id':'fixture','task_id':'st-fixture','code':pack.NEW_IDS[0],
             'source':{'path':case['path']},'start':{'line':case['start_line']},'end':{'line':case['end_line']},
             'dataflow_evidence':{'state':'not_provided'},'result_ref':{},'raw_ref':{}}
        result=compare(ds,{'specification':{'inputs':[{'path':p} for p in selected]}},run,[obs])
        self.assertEqual(next(x for x in result['cases'] if x['case']['id']==case['id'])['classification'],'unassessable')

if __name__=='__main__':unittest.main()
