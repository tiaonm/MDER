# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Pure child-filter units only; native behavior is tested by the full suite."""
from types import SimpleNamespace as NS
from pathlib import Path
import json,os,unittest,subprocess,sys,hashlib
from product_console.security.native_tool import pack_version

ROOT=Path(__file__).resolve().parents[2]


class Trivia(unittest.TestCase):
    def chosen(self,kinds):
        label=os.environ['D111_AUTHOR_COMPOSITION'];base=ROOT/'runtime/security/native-engine/v1/compositions'/label
        expected=json.loads((ROOT/'runtime/d111/nosql-template-20261103-v1'/(label+'.json')).read_bytes())
        self.assertEqual(hashlib.sha256((base/'composition-manifest.json').read_bytes()).hexdigest(),expected['sha256'])
        # Root has the older read-only core. Use the exact author projection,
        # never patch native imports or substitute a parser to make a unit pass.
        script="""import sys,json
from types import SimpleNamespace as NS
sys.path.insert(0,sys.argv[1])
from security_engine.rules.js_trivia import semantic_children
polls=[];node=NS(named_children=[NS(type=k) for k in json.loads(sys.argv[2])])
values=list(semantic_children(node,NS(poll=lambda:polls.append(True))))
print(json.dumps([[v.type for v in values],polls]))
"""
        run=subprocess.run([sys.executable,'-I','-B','-X','utf8','-c',script,str(base),json.dumps(kinds)],capture_output=True,timeout=30)
        self.assertEqual(run.returncode,0,run.stderr.decode('utf8','replace'))
        return json.loads(run.stdout)
    def test_01_only_actual_comment_type_omitted(self):
        self.assertEqual(self.chosen(['comment','pair','comment'])[0],['pair'])
    def test_02_spread_and_accessor_preserved(self):
        self.assertEqual(self.chosen(['spread_element','method_definition'])[0],['spread_element','method_definition'])
    def test_03_string_not_comment(self):
        self.assertEqual(self.chosen(['string','identifier'])[0],['string','identifier'])
    def test_04_skipped_comments_still_polled(self):
        self.assertEqual(len(self.chosen(['comment']*50)[1]),50)
    def test_05_old_core_and_rc2_not_modified(self):
        base=ROOT/'runtime/security/native-engine/v1/compositions'
        a=base/'d111-candidate-r9';b=base/os.environ['D111_AUTHOR_COMPOSITION']
        self.assertEqual((a/'security_engine/semantics/lowering/javascript.py').read_bytes(),(b/'security_engine/semantics/lowering/javascript.py').read_bytes())
        for name in ('rules.json','models.json','manifest.json','README.md'):
            self.assertEqual((ROOT/'rules/native-source/0.1.3-rc2'/name).read_bytes(),(a/'rules/native-source/0.1.3-rc2'/name).read_bytes())
        self.assertEqual(pack_version('native-source/0.1.3-rc3'),('native-source-adapter/0.1.3-rc3','0.1.3-rc3'))
