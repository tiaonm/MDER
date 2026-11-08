# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Authored, NOT executed in D36. No engine/application/database/target requests."""
import copy
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from product_console.security import rule_pack, sql_rule_pack as pack, contracts as c
from product_console.security import calibration_datasets as datasets
from product_console.security.adapters.semgrep import SemgrepAdapter
from product_console.security.adapters.python_sql import PythonSQLAdapter, selection
from product_console.security.semgrep_tasks import SemgrepTasks

ROOT=Path(__file__).resolve().parents[2]


def detail(dataset_id):
    dataset=datasets.load(ROOT,dataset_id)
    return {'snapshot':{'id':'ss-'+'1'*32,'source_sha256':'a'*64,'selection_sha256':'b'*64,
                        'files':dataset['source_files'],'excluded':[],
                        'calibration':{'dataset_id':dataset_id,'dataset_sha256':dataset['sha256']}},
            'plan':{'sha256':'c'*64}}


class SQLContractTests(unittest.TestCase):
    def test_old_default_bytes_and_arguments(self):
        self.assertEqual(rule_pack.load(ROOT)['id'],'security-baseline/0.1.0')
        self.assertEqual(SemgrepAdapter().pack_sha256,rule_pack.SHA256)
        self.assertNotIn('--config=/rules/baseline.json',SemgrepAdapter.arguments())
        self.assertNotIn('--dataflow-traces',SemgrepAdapter.arguments())

    def test_package_configs_and_provenance(self):
        value=pack.load(ROOT)
        self.assertEqual(len(value['new_rule_ids']),2)
        self.assertEqual(len(value['rules']),10)
        self.assertEqual((pack.folder(ROOT)/'baseline.json').read_bytes(),(rule_pack.folder(ROOT)/'rules.json').read_bytes())
        self.assertFalse(pack.binding(ROOT)['execution_authorized'])
        text=(pack.folder(ROOT)/'rules.json').read_text()
        for forbidden in ('BenchmarkTest','expectedresults','expected_source','00099','00283'):
            self.assertNotIn(forbidden,text)

    def test_scopes_and_explicit_cumulative_regression(self):
        for ident,count,configs in [('python-sql-four-v1',4,['rules.json']),
                                    ('python-sql-models-v1',16,['rules.json']),
                                    ('python-sql-regression-v1',16,['rules.json','baseline.json'])]:
            adapter, selected, digest=selection(ROOT,detail(ident))
            self.assertEqual(len(selected['specification']['inputs']),count)
            self.assertEqual(selected['specification']['active_configs'],configs)
            self.assertEqual(c.digest(c.encoded(selected)),digest)
            self.assertFalse(selected['execution_enabled'])
            self.assertEqual('--config=/rules/baseline.json' in adapter.arguments(),len(configs)==2)

    def test_unapproved_sources_and_changed_labels_fail(self):
        changed=detail('python-sql-four-v1')
        for mutation in ('sha','files','excluded','id'):
            bad=copy.deepcopy(changed)
            if mutation=='sha':bad['snapshot']['calibration']['dataset_sha256']='0'*64
            if mutation=='files':bad['snapshot']['files']=bad['snapshot']['files'][:-1]
            if mutation=='excluded':bad['snapshot']['excluded']=[{'path':'extra.py'}]
            if mutation=='id':bad['snapshot']['calibration']['dataset_id']='sast-baseline-v1'
            with self.assertRaises(Exception):selection(ROOT,bad)

    def test_models_remain_separate_and_not_run(self):
        models=datasets.load(ROOT,'python-sql-models-v1')
        self.assertEqual(sum(x['expected'] for x in models['cases']),4)
        self.assertEqual(len(models['cases']),16)
        self.assertEqual(len(models['strata']),1)
        old=datasets.load(ROOT,'sast-baseline-v1')
        self.assertEqual(len(old['cases']),28)
        self.assertNotEqual(old['expected_rule_pack_sha256'],models['expected_rule_pack_sha256'])
        regression=datasets.load(ROOT,'python-sql-regression-v1')
        self.assertEqual(old['source_files'],regression['source_files'])
        for before,after in zip(old['cases'],regression['cases']):
            for field in ('id','path','expected','expected_source','start_line','end_line','stratum'):
                self.assertEqual(before[field],after[field])

    def test_versioned_dispatch_rejects_substitution(self):
        old=SemgrepAdapter().prepare({},detail('python-sql-four-v1'))
        self.assertIs(SemgrepTasks.components(old)[1],rule_pack)
        spec=PythonSQLAdapter().prepare({},detail('python-sql-four-v1'))
        self.assertIs(SemgrepTasks.components(spec)[1],pack)
        spec['rule_pack_sha256']=rule_pack.SHA256
        with self.assertRaises(ValueError):SemgrepTasks.components(spec)

    def test_selection_does_not_use_engine(self):
        with patch('subprocess.Popen',side_effect=AssertionError('not a selection operation')):
            selection(ROOT,detail('python-sql-four-v1'))


if __name__=='__main__':unittest.main()
