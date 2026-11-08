"""预算投影文件级正负例；不调用CLI、引擎或服务。"""
from copy import deepcopy
from pathlib import Path
import sys
import unittest
import uuid

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))
from verification.d129 import prepare as p
from product_console.security import contracts as c
from product_console.security.adapters.osv import strict_json


class ProjectionTests(unittest.TestCase):
    def setUp(self):
        self.home = ROOT / 'runtime/d129/unit-inputs' / ('projection-' + uuid.uuid4().hex)
        self.home.mkdir(parents=True)
        self.scope = strict_json((ROOT / 'runtime/d128/frozen-inputs.json').read_bytes())
        self.oracle = strict_json((ROOT / 'runtime/d128/grading-oracles.json').read_bytes())
        self.amendment = deepcopy(p.AMENDMENT)

    def inputs(self):
        (self.home / 'frozen-inputs.json').write_bytes(c.encoded(self.scope))
        self.oracle['original_scope_sha256'] = c.digest(c.encoded(self.scope))
        (self.home / 'grading-oracles.json').write_bytes(c.encoded(self.oracle))
        (self.home / 'budget-amendment.json').write_bytes(c.encoded(self.amendment))
        return {name: (self.home / name).read_bytes() for name in
            ('frozen-inputs.json', 'grading-oracles.json', 'budget-amendment.json')}

    def test_projection_preserves_composer_originals(self):
        before = self.inputs(); result = p.project_budget(self.home)
        for name, raw in before.items():
            self.assertEqual((self.home / name).read_bytes(), raw)
        actual = strict_json((self.home / 'approved-scope.json').read_bytes())
        self.assertEqual(actual['budget']['docker_commands_maximum'], 1600)
        self.assertEqual(result['consumed_not_reset'], 1068)
        self.assertEqual(actual['groups'], self.scope['groups'])

    def test_unconfirmed_approval_creates_no_projection(self):
        self.amendment['user_confirmed'] = False; self.inputs()
        with self.assertRaises(ValueError): p.project_budget(self.home)
        self.assertFalse((self.home / 'approved-scope.json').exists())

    def test_noninteger_previous_budget_rejected(self):
        self.scope['budget']['docker_commands_maximum'] = 1200.0; self.inputs()
        with self.assertRaises(ValueError): p.project_budget(self.home)

    def test_source_oracle_mismatch_rejected_before_projection(self):
        self.inputs()
        (self.home / 'grading-oracles.json').write_bytes(c.encoded({**self.oracle, 'original_scope_sha256':'0'*64}))
        with self.assertRaises(ValueError): p.project_budget(self.home)
        self.assertFalse((self.home / 'approved-scope.json').exists())

    def test_reentry_cannot_overwrite_approved_bytes(self):
        self.inputs(); p.project_budget(self.home)
        before = (self.home / 'approved-scope.json').read_bytes()
        with self.assertRaises(FileExistsError): p.project_budget(self.home)
        self.assertEqual((self.home / 'approved-scope.json').read_bytes(), before)

    def test_existing_failed_oracle_not_overwritten(self):
        self.inputs(); old = b'{"failure":"retained"}'
        (self.home / 'approved-oracles.json').write_bytes(old)
        with self.assertRaises(FileExistsError): p.project_budget(self.home)
        self.assertEqual((self.home / 'approved-oracles.json').read_bytes(), old)

    def test_changed_expectation_rejected_with_projection_retained(self):
        self.oracle['strict_cases'][0]['sink'] = None; self.inputs()
        with self.assertRaises(ValueError): p.project_budget(self.home)
        self.assertTrue((self.home / 'approved-oracles.json').exists())

    def test_changed_memory_threshold_not_approved(self):
        self.scope['budget']['host_minimum_bytes'] = 1; self.inputs()
        with self.assertRaises(ValueError): p.project_budget(self.home)

    def test_changed_deadline_not_approved(self):
        self.scope['budget']['file_deadline_ms'] = 10000; self.inputs()
        with self.assertRaises(ValueError): p.project_budget(self.home)


if __name__ == '__main__': unittest.main(verbosity=2)
