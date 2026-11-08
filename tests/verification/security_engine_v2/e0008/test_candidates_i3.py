"""生产候选投影的手工抽象状态检查；不是原生解析/摘要求解执行结果。"""
from types import SimpleNamespace
from dataclasses import replace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.evidence import candidates
from security_engine.semantics.calls import CallRequest
from security_engine.semantics.domain import Value, State, HeapObject
from security_engine.semantics.ir import Origin, EvidenceStep
from security_engine.semantics.limits import Budget
from ..e0007.support import Unit


class StaticCandidateProjectionTests(unittest.TestCase):
    def setUp(self):
        self.c = catalogue(); self.u = Unit('projection.py')
        span = self.u.source.span(0, min(12,len(self.u.source.data)))
        self.origin = Origin('span',self.u.path,self.u.source.sha256,tuple(span.items()))
        self.entries = {self.u.path:{'path':self.u.path,'bytes':len(self.u.source.raw),'sha256':self.u.source.sha256}}
        self.data = {self.u.path:self.u.source.raw}

    def project(self, target, values, *, language='python', labels=(), state=None, proof=True):
        descriptor = self.c.resolve(language,target); self.assertIsNotNone(descriptor)
        token = 'external-test-input'
        origin = self.origin
        source_model = self.c.resolve('python','flask.request.values')
        sources = {token:{'origin':origin,'model':source_model,'target':'flask.request.values','conditions':['手工抽象状态开发用例，不是源代码已解析或已运行。']}}
        argument_steps = tuple('arg'+str(i) for i in range(len(values)))
        request = CallRequest('handler',(), 'call',origin,Value(),tuple(values),tuple(labels),state or State(reachable=True),argument_steps)
        evidence = {'source':EvidenceStep('source','handler','rule_source',origin,(),frozenset((token,)))} if proof else {}
        for i,value in enumerate(values):
            evidence[argument_steps[i]]=EvidenceStep(argument_steps[i],'handler','name',origin,('source',)if proof else (),value.sources)
        b=SimpleNamespace(sources=sources,calls={'call':{'target':target,'conditions':[]}},usage_gaps=[])
        engine=SimpleNamespace(sinks={('handler',(), 'call'):(descriptor,request)},bindings=b,budget=Budget(),evidence=evidence,
                               model_calls={},resolver=SimpleNamespace(functions={'handler':SimpleNamespace(language=language)}))
        job=SimpleNamespace(workspace='development-workspace',snapshot_id='development-snapshot')
        output, suppressed, gaps = candidates(engine,self.c,(descriptor['rule'],),self.entries,self.data,job)
        return output,suppressed,gaps,b

    def source(self): return replace(Value.parameter('external-test-input'),types=frozenset(('str',)))
    def fixed(self,text='/srv/files/readme.txt'): return Value.literal('str',text)

    def test_open_source_is_cwe22_candidate_with_precise_input_and_sink(self):
        rows,_,_,_=self.project('builtin.open',(self.source(),))
        self.assertEqual(len(rows),1); row=rows[0]
        self.assertEqual((row['rule_id'],row['cwe'],row['classification']),('native.path','CWE-22','candidate_only'))
        self.assertIsNotNone(row['input_location']); self.assertIsNotNone(row['sink_location'])
        self.assertFalse(row['evidence']['runtime_trace']); self.assertFalse(row['evidence']['security_confirmation'])

    def test_fixed_path_not_candidate(self):
        self.assertFalse(self.project('builtin.open',(self.fixed(),))[0])

    def test_open_mode_not_path_slot(self):
        self.assertFalse(self.project('builtin.open',(self.fixed(),self.source()))[0])

    def test_keyword_file_uses_actual_proof_index(self):
        rows,_,_,_=self.project('builtin.open',(self.fixed('r'),self.source()),labels=('mode','file'))
        self.assertEqual(rows[0]['evidence']['paths'][0][-1]['id'],'arg1')

    def test_missing_proof_does_not_invent_closed_static_path(self):
        rows,_,_,_=self.project('builtin.open',(self.source(),),proof=False)
        self.assertEqual(rows[0]['evidence']['state'],'partial_static')

    def test_unknown_sanitization_is_gap_not_safety(self):
        rows,_,gaps,b=self.project('builtin.open',(self.source().lose('unknown_cleaner_effect'),))
        self.assertEqual(len(rows),1);self.assertEqual(rows[0]['evidence']['state'],'partial_static')
        self.assertTrue(gaps);self.assertTrue(b.usage_gaps)

    def test_flask_fixed_root_child_source_is_normal_structure(self):
        self.assertFalse(self.project('flask.send_from_directory',(self.fixed('/srv/files'),self.source()))[0])

    def test_flask_controlled_directory_stays_candidate_and_gap(self):
        rows,_,gaps,b=self.project('flask.send_from_directory',(self.source(),self.fixed('readme.txt')))
        self.assertEqual(len(rows),1);self.assertTrue(b.usage_gaps);self.assertTrue(gaps)

    def test_flask_unknown_root_does_not_manufacture_child_candidate(self):
        rows,_,gaps,_=self.project('flask.send_from_directory',(Value.unknown('missing-root'),self.source()))
        self.assertFalse(rows);self.assertTrue(gaps)

    def test_express_download_display_filename_is_not_path(self):
        self.assertFalse(self.project('express.response.download',(self.fixed(),self.source()),language='javascript')[0])

    def test_express_send_file_source_is_conditional(self):
        rows,_,gaps,b=self.project('express.response.sendFile',(self.source(),),language='javascript')
        self.assertEqual(len(rows),1);self.assertTrue(rows[0]['conditions']);self.assertTrue(gaps);self.assertTrue(b.usage_gaps)
        self.assertIn('file_path_containment_not_proven',rows[0]['evidence']['gaps'])

    def test_node_fd_value_not_cwe22_path(self):
        value=replace(self.source(),types=frozenset(('number',)))
        rows,_,gaps,_=self.project('fs.readFile',(value,),language='javascript')
        self.assertFalse(rows);self.assertTrue(gaps)

    def test_sql_values_not_query_text(self):
        v=Value(points=frozenset(('config',)))
        state=State(reachable=True).object('config',HeapObject(fields=(('text',self.fixed('SELECT 1')),('values',self.source()))))
        self.assertFalse(self.project('pg.Pool.query',(v,),language='javascript',state=state)[0])

    def test_query_text_source_keeps_actual_argument_evidence(self):
        v=Value(points=frozenset(('config',)))
        state=State(reachable=True).object('config',HeapObject(fields=(('text',self.source()),)))
        self.assertEqual(len(self.project('pg.Client.query',(v,),language='javascript',state=state)[0]),1)

    def test_request_generic_url_keyword_not_method_slot(self):
        rows,_,_,_=self.project('requests.request',(self.source(),self.fixed('GET')),labels=('url','method'))
        self.assertEqual(len(rows),1);self.assertEqual(rows[0]['evidence']['paths'][0][-1]['id'],'arg0')

    def test_node_http_headers_not_destination(self):
        v=Value(points=frozenset(('config',)))
        state=State(reachable=True).object('config',HeapObject(fields=(('hostname',self.fixed('example.invalid')),('headers',self.source()))))
        self.assertFalse(self.project('http.request',(v,),language='javascript',state=state)[0])

    def test_node_http_host_source_is_candidate(self):
        v=Value(points=frozenset(('config',)))
        state=State(reachable=True).object('config',HeapObject(fields=(('hostname',self.source()),)))
        self.assertEqual(len(self.project('http.request',(v,),language='javascript',state=state)[0]),1)
