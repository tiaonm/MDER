"""修订接续范围的纯工程负例；伪造材料仅检守卫，不当实际包或执行成绩。"""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json
import unittest
from verification.d127 import acceptance as resume


class ResumeScope(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory(); self.addCleanup(self.temp.cleanup); self.home = Path(self.temp.name)
        candidate = {k: k for k in ('rule_pack','rule_pack_sha256','model_pack_sha256','image_id',
            'docker_sha256','engineering_workspaces','worker_path','admission')}
        self.old = {k:k for k in ('budget','real_sources','source_execution','model_calls',
            'legacy_expected_unchanged','E_manifest_ref','E_archive_ref','default_installation_ref')}
        self.old['groups'] = [{'stratum':name,'cases':[name], 'candidate':deepcopy(candidate)}
                              for name in ('compatibility','strict')]
        self.scope = deepcopy(self.old)
        for key, name in (('original_scope_ref','old.json'),('original_oracles_ref','old-oracles.json'),
                          ('repair_manifest_ref','repair.json'),('repair_archive_ref','repair.json')):
            self.scope[key] = {'path':str(self.home/name)}
        self.before = {'original_scope_sha256':'before','strict_cases':[{'expected':'unchanged'}]}
        self.grading = {**self.before,'original_scope_sha256':'after'}
        for name, data in (('old.json',self.old),('old-oracles.json',self.before),('repair.json',{})):
            (self.home/name).write_text(json.dumps(data),encoding='utf8')

    def verify(self):
        (self.home/'scope.json').write_text(json.dumps(self.scope),encoding='utf8')
        (self.home/'grading.json').write_text(json.dumps(self.grading),encoding='utf8')
        with patch.object(resume,'SCOPE',self.home/'scope.json'), \
             patch.object(resume,'ORACLES',self.home/'grading.json'), \
             patch.object(resume.native,'verify_ref',side_effect=lambda row:Path(row['path'])):
            return resume.validate_unchanged_expectations()

    def test_unchanged_boundaries_allow_identity_revision(self):
        self.scope['groups'][0]['candidate']['composition_sha256']='new'
        self.assertEqual(self.verify()['groups'][0]['candidate']['composition_sha256'],'new')

    def test_no_missing_stratum(self):
        self.scope['groups'].pop()
        with self.assertRaisesRegex(ValueError,'STRATA'):self.verify()

    def test_no_duplicate_stratum(self):
        self.scope['groups'][1]=deepcopy(self.scope['groups'][0])
        with self.assertRaisesRegex(ValueError,'STRATA'):self.verify()

    def test_case_expectations_unchanged(self):
        self.scope['groups'][1]['cases']=['new']
        with self.assertRaisesRegex(ValueError,'CASES'):self.verify()

    def test_budget_cannot_reset(self):
        self.scope['budget']='increased'
        with self.assertRaisesRegex(ValueError,'SCOPE'):self.verify()

    def test_sources_cannot_expand(self):
        self.scope['real_sources']='new project'
        with self.assertRaisesRegex(ValueError,'SCOPE'):self.verify()

    def test_model_digest_must_stay(self):
        self.scope['groups'][1]['candidate']['model_pack_sha256']='changed'
        with self.assertRaisesRegex(ValueError,'BOUNDARY'):self.verify()

    def test_new_workspace_not_admitted(self):
        self.scope['groups'][1]['candidate']['engineering_workspaces']='widened'
        with self.assertRaisesRegex(ValueError,'BOUNDARY'):self.verify()

    def test_oracle_content_cannot_change(self):
        self.grading['strict_cases']=[{'expected':'adjusted'}]
        with self.assertRaisesRegex(ValueError,'EXPECTATIONS'):self.verify()

    def test_original_engine_identity_preserved(self):
        self.scope['E_manifest_ref']='other baseline'
        with self.assertRaisesRegex(ValueError,'SCOPE'):self.verify()


if __name__ == '__main__': unittest.main()
