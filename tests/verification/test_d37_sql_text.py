"""Parser contract fixtures, not engine evidence. Engines only run in named D37 jobs."""
import copy
import unittest
from product_console.security import sql_text_evidence as t, contracts as c
from product_console.security.adapters.python_sql_text import PythonSQLTextAdapter,PythonSQLStreamAdapter
from product_console.security.semgrep_tasks import SemgrepTasks
from verification.test_d36_python_sql import detail

SOURCE=b'value = input_value\nsql = value\ncur.execute(sql)\n'
ROW={'source':{'path':'model.py','bytes':len(SOURCE),'sha256':c.digest(SOURCE)},
     'rule_id':'PY.SQL.MODELED-FLOW-003','start':{'line':3}}
TEXT=('model.py\n  ❯❱ PY.SQL.MODELED-FLOW-003\n    3┆ cur.execute(sql)\n'
      'Taint comes from:\n    1┆ value = input_value\n'
      'Taint flows through these intermediate variables:\n    2┆ sql = value\n'
      'This is how taint reaches the sink:\n    3┆ cur.execute(sql)\n').encode()


class TextEvidenceContracts(unittest.TestCase):
    def test_actual_span_in_utf8_bytes(self):
        item=t.map_evidence(TEXT,[ROW],lambda row:SOURCE)[0]
        self.assertEqual(item['state'],'engine_provided')
        span=item['raw_ref']['byte_range']
        self.assertIn(b'Taint comes from:',TEXT[span['start']:span['end']])
        self.assertEqual(item['raw_ref']['sha256'],c.digest(TEXT))

    def test_missing_trace_is_not_promoted(self):
        text=b'model.py\n'+('❯❱ PY.SQL.MODELED-FLOW-003\n3┆ cur.execute(sql)\n').encode()
        self.assertEqual(t.map_evidence(text,[ROW],lambda row:SOURCE)[0]['state'],'not_provided')

    def test_source_hash_changed(self):
        with self.assertRaisesRegex(ValueError,'SOURCE_BYTES'):t.map_evidence(TEXT,[ROW],lambda row:SOURCE+b' ')

    def test_source_snippet_changed(self):
        with self.assertRaisesRegex(ValueError,'SNIPPET'):t.map_evidence(TEXT.replace(b'sql = value',b'sql = other'),[ROW],lambda row:SOURCE)

    def test_mismatched_json_finding(self):
        row=copy.deepcopy(ROW);row['rule_id']='PY.SQL.REQUEST-TO-EXEC-002'
        with self.assertRaisesRegex(ValueError,'FINDING_SET'):t.map_evidence(TEXT,[row],lambda row:SOURCE)

    def test_ambiguous_matches_do_not_get_trace(self):
        self.assertTrue(all(x['state']=='not_provided' for x in t.map_evidence(TEXT,[ROW,copy.deepcopy(ROW)],lambda row:SOURCE)))

    def test_ansi_is_not_silently_rewritten(self):
        with self.assertRaisesRegex(ValueError,'ANSI'):t.map_evidence(b'\x1b[1m'+TEXT,[ROW],lambda row:SOURCE)

    def test_versioned_arguments_and_factory(self):
        adapter=PythonSQLTextAdapter();spec=adapter.prepare({},detail('python-sql-models-v1'))
        self.assertEqual(spec['schema'],'semgrep-specification/v3')
        self.assertIn('--text-output=/tmp/semgrep-dataflow.txt',adapter.arguments())
        self.assertIn('--json',adapter.arguments())
        self.assertIsInstance(SemgrepTasks.components(spec)[0],PythonSQLTextAdapter)

    def test_v4_stream_does_not_depend_on_tmpfs_after_exit(self):
        adapter=PythonSQLStreamAdapter();spec=adapter.prepare({},detail('python-sql-models-v1'))
        self.assertEqual(spec['schema'],'semgrep-specification/v4')
        self.assertIn('--text-output=/dev/stderr',adapter.arguments())
        self.assertNotIn('--text-output=/tmp/semgrep-dataflow.txt',adapter.arguments())
        self.assertIsInstance(SemgrepTasks.components(spec)[0],PythonSQLStreamAdapter)


if __name__=='__main__':unittest.main()
