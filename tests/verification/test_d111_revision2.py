# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Revision-specific catalogue checks and exact-composition pure guard unit."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest
from engine_protocol.rules import digest
from security_engine.rules.catalog import Catalogue

ROOT=Path(__file__).resolve().parents[2]


def docs():
    p=ROOT/'rules/native-source/0.1.3-rc2'
    return json.loads((p/'rules.json').read_bytes()),json.loads((p/'models.json').read_bytes())


class Revision(unittest.TestCase):
    def test_01_new_catalogue70(self):
        c=Catalogue.parse(*docs());self.assertEqual((len(c.rules),len(c.models)),(11,70))
    def test_02_rc1_pack_preserved(self):
        for name in ('rules.json','models.json','manifest.json','README.md'):
            self.assertEqual((ROOT/'rules/native-source/0.1.3-rc1'/name).read_bytes(),
                             (ROOT/'runtime/security/native-engine/v1/compositions/d111-candidate-r7/rules/native-source/0.1.3-rc1'/name).read_bytes())
    def test_03_node_paths_not_external_sources(self):
        m=Catalogue.parse(*docs()).resolve('javascript','builtin.__dirname')
        self.assertEqual((m['role'],m['returns_type'],m['condition']),('intrinsic','str','node_module_context'))
    def test_04_express_lifecycle_not_pure(self):
        m=Catalogue.parse(*docs()).resolve('javascript','express.application.use')
        self.assertEqual((m['role'],m['returns_from'],m['sanitizes']),('opaque',[],[]))
    def test_05_unknown_intrinsic_not_admitted(self):
        self.assertIsNone(Catalogue.parse(*docs()).resolve('javascript','builtin.globalSecret'))
    def test_06_per_source_numeric_guard_meet(self):
        label=os.environ['D111_AUTHOR_COMPOSITION'];base=ROOT/'runtime/security/native-engine/v1/compositions'/label
        script="""import sys
sys.path.insert(0,sys.argv[1])
from dataclasses import replace
from security_engine.rules.engine import nosql_guards
from security_engine.semantics.domain import Value
x=Value(sources=frozenset(('source:x',)),guarantees=frozenset(('nosql_numeric:source:x','nosql_scalar:source:x')))
y=Value.parameter('source:y')
assert 'nosql_numeric:source:x' in nosql_guards((x,y))
assert 'nosql_numeric:source:y' not in nosql_guards((x,y))
assert 'nosql_numeric:source:x' not in nosql_guards((x,Value.unknown('opaque')))
assert not x.lose('unknown').guarantees
print('per_source_guards_checked')
"""
        run=subprocess.run([sys.executable,'-I','-B','-X','utf8','-c',script,str(base)],capture_output=True,timeout=30)
        self.assertEqual(run.returncode,0,run.stderr.decode('utf8','replace'));self.assertIn(b'per_source_guards_checked',run.stdout)
