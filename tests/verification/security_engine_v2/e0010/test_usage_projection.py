"""真实候选投影函数的形状回归；手工CallRequest不冒充实际lower或native。"""
import unittest
from pathlib import Path
from hashlib import sha256
import json
from types import SimpleNamespace

from security_engine.project.build import usage_gaps
from security_engine.rules.evidence import candidates
from security_engine.semantics.calls import CallRequest
from security_engine.semantics.ir import Origin
from security_engine.semantics.domain import Value, State
from security_engine.semantics.limits import Budget
from ..e0008 import test_candidates_i3 as candidate_fixture


class UsageGapProjectionTests(unittest.TestCase):
    def setUp(self):
        # 复用旧用例的私有状态构造，不继承/导入TestCase类为模块成员而重复发现旧测试。
        self.fixture = candidate_fixture.StaticCandidateProjectionTests()
        self.fixture.setUp()

    def assert_rejected_shape(self, values, labels, expected):
        rows, suppressed, gaps, bindings = self.fixture.project('builtin.open', values, labels=labels)
        self.assertEqual(rows, [])
        self.assertEqual(suppressed, 0)
        self.assertTrue(any(message.endswith(':' + expected) for message in gaps), gaps)
        self.assertEqual(len(bindings.usage_gaps), 1)
        origin, caller, site, reason = bindings.usage_gaps[0]
        self.assertEqual((origin, caller, site, reason),
                         (self.fixture.origin, 'handler', 'call', expected))
        return bindings

    def test_kwargs_expansion_reaches_precise_usage_gap_without_candidate(self):
        # 对应原生失败的file=来源、**options形状；不把通用partial替代具名原因。
        self.assert_rejected_shape((self.fixture.source(), Value(points=frozenset(('options',)))),
                                   ('file', '**'), 'usage_argument_shape_unknown')

    def test_positional_expansion_also_reaches_shape_gap(self):
        self.assert_rejected_shape((self.fixture.source(),), ('*',), 'usage_argument_shape_unknown')

    def test_duplicate_keyword_is_not_silently_skipped(self):
        self.assert_rejected_shape((self.fixture.source(), self.fixture.source()),
                                   ('file', 'file'), 'usage_argument_shape_unknown')

    def test_missing_path_argument_has_specific_primary_gap(self):
        self.assert_rejected_shape((), (), 'usage_primary_argument_unresolved')

    def test_positional_keyword_collision_keeps_specific_gap(self):
        self.assert_rejected_shape((self.fixture.source(), self.fixture.source()),
                                   ('', 'file'), 'usage_primary_argument_unresolved')

    def test_valid_file_keyword_keeps_original_argument_proof(self):
        rows, _, gaps, bindings = self.fixture.project(
            'builtin.open', (self.fixture.fixed('r'), self.fixture.source()), labels=('mode', 'file'))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['evidence']['paths'][0][-1]['id'], 'arg1')
        self.assertFalse(any('usage_argument_shape_unknown' in message or
                             'usage_primary_argument_unresolved' in message for message in gaps))
        self.assertFalse(any(reason.startswith('usage_') for _, _, _, reason in bindings.usage_gaps))

    def test_known_constant_path_stays_normal_without_shape_gap(self):
        rows, suppressed, gaps, bindings = self.fixture.project('builtin.open', (self.fixture.fixed(),))
        self.assertEqual((rows, suppressed, gaps), ([], 0, []))
        self.assertEqual(bindings.usage_gaps, [])

    def test_produced_gap_projects_original_call_origin_and_function(self):
        bindings = self.assert_rejected_shape((self.fixture.source(), Value(points=frozenset(('options',)))),
                                              ('file', '**'), 'usage_argument_shape_unknown')
        bindings.budget = Budget()
        captured = []

        def capture(kind, path, span, fid=None, cid=None, reason=''):
            captured.append((kind, path, span, fid, cid, reason))

        # 使用生产usage_gaps函数和既有gap闭包签名；不新增wire、合成summary或编造位置。
        facts = {'bindings': bindings, 'functions': [{'id': 'handler'}],
                 'calls': [{'id': 'call'}], 'gap': capture}
        usage_gaps(facts)
        self.assertEqual(captured, [('binding_ambiguity', self.fixture.origin.path,
                                    dict(self.fixture.origin.coordinates), 'handler', 'call',
                                    'usage_argument_shape_unknown')])

    def test_native_failure_location_replayed_as_pure_usage_projection(self):
        # 只读准确原件重放CallRequest形状/原点，不解析源码，不重跑RuleEngine/native。
        root=Path(__file__).resolve().parents[4]
        folder=root/'runtime/d126/run-20261105-211229-1befb5/native/strict/case-10-py-unsupported-keyword-expansion'
        grade=json.loads((folder/'grade.json').read_text(encoding='utf-8'))
        for name in ('project-analysis.json','job/job.json','job/source/views.py'):
            ref=next(a for a in grade['artifacts']if a['path'].endswith('/'+name))
            raw=(root/ref['path']).read_bytes()
            self.assertEqual((len(raw),sha256(raw).hexdigest()),(ref['bytes'],ref['sha256']))
        project=json.loads((folder/'project-analysis.json').read_text(encoding='utf-8'))
        document=json.loads((folder/'job/job.json').read_text(encoding='utf-8'))
        call=next(c for c in project['calls']if c['target_api']=='builtin.open')
        origin=Origin('span',call['path'],call['span']['file_sha256'],tuple(sorted(call['span'].items())))
        descriptor=self.fixture.c.resolve('python','builtin.open')
        request=CallRequest(call['caller'],(),call['id'],origin,Value(),
                            (Value.parameter('native-input-shape'),Value(points=frozenset(('options',)))),
                            ('file','**'),State(reachable=True),('input-proof','options-proof'))
        bindings=SimpleNamespace(usage_gaps=[],sources={},calls={call['id']:{'target':'builtin.open','conditions':[]}},budget=Budget())
        engine=SimpleNamespace(sinks={('site',):(descriptor,request)},bindings=bindings,budget=bindings.budget,evidence={},model_calls={},
                               resolver=SimpleNamespace(functions={call['caller']:SimpleNamespace(language='python')}))
        entries={r['path']:r for r in document['files']};data={'views.py':(folder/'job/source/views.py').read_bytes()}
        rows,_,gaps=candidates(engine,self.fixture.c,('native.path',),entries,data,
                              SimpleNamespace(workspace=document['workspace'],snapshot_id=document['snapshot_id']))
        self.assertEqual(rows,[]);self.assertTrue(any(g.endswith(':usage_argument_shape_unknown')for g in gaps))
        captured=[]
        usage_gaps({'bindings':bindings,'functions':project['functions'],'calls':project['calls'],
                    'gap':lambda kind,path,span,fid=None,cid=None,reason='':captured.append((kind,path,span,fid,cid,reason))})
        self.assertEqual(captured,[('binding_ambiguity','views.py',call['span'],call['caller'],call['id'],'usage_argument_shape_unknown')])
        self.assertEqual(captured[0][2]['start_line'],4)
