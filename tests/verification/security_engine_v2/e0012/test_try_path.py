"""原创良性控制流资料→手工IR→现有求解与候选；不是目标lower/运行。"""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates
from security_engine.semantics.ir import Handler, Program, SourcePermit
from security_engine.semantics.limits import Budget
from ..e0011.test_flow_projection import material_unit, at


MATERIAL = '''import os
def read_document(incoming):
    if incoming.user.is_authenticated:
        if incoming.method == "GET":
            return "ready"
        else:
            document = incoming.POST["document"]
            try:
                root = os.path.dirname(__file__)
                location = os.path.join(root, document)
                document = open(location, "r")
                return document.read()
            except:
                return "missing"
    return "login"
'''


def analyze(*, reference='__file__', constant=False, source_rebound=False, early=None, unknown_root=False):
    # 只手工构造已具名的原创资料，不解析目标，不补写任何已有源码或冻结预期。
    text = MATERIAL.replace('__file__', reference)
    if constant:
        text = text.replace('incoming.POST["document"]', '"readme.txt"')
    h = material_unit('sample/handlers.py', text)
    h.import_('os', 'os', namespace=True)
    at(h, '"readme.txt"' if constant else 'incoming.POST["document"]')
    value = h.literal('readme.txt') if constant else h.x('field', h.member(h.name('incoming'), 'POST'), h.literal('document'))
    source_stmt = h.stmt('assign', (value,), (h.name('document'),))
    at(h, 'os.path.dirname(' + reference + ')')
    root_call = h.call(h.member(h.member(h.name('os'), 'path'), 'dirname'),
                       h.literal('context') if unknown_root else h.name(reference))
    root_stmt = h.stmt('assign', (root_call,), (h.name('root'),))
    at(h, 'os.path.join(root, document)')
    joined = h.call(h.member(h.member(h.name('os'), 'path'), 'join'), h.name('root'), h.name('document'))
    joined_stmt = h.stmt('assign', (joined,), (h.name('location'),))
    at(h, 'open(location, "r")')
    opened = h.call(h.name('open'), h.name('location'), h.literal('r'))
    # sink访问后才覆盖document，不能拿最终cell形态否定此前实参的实际来源。
    open_stmt = h.stmt('assign', (opened,), (h.name('document'),))
    at(h, 'document.read()')
    read_stmt = h.stmt('return', (h.call(h.member(h.name('document'), 'read')),))
    at(h, '"missing"')
    handler = Handler(h.origin, (h.stmt('return', (h.literal('missing'),)),), catch_all=True)
    inside = (root_stmt, joined_stmt, open_stmt, read_stmt)
    if early:
        # Python raise在已冻结私有IR中是throw；不把未知statement伪装成明确异常。
        inside = (h.stmt('throw' if early == 'raise' else early, (h.literal('stop'),)), *inside)
    wrapped = h.stmt('try', body=inside, handlers=(handler,))
    branch = [source_stmt]
    if source_rebound:
        branch.append(h.stmt('assign', (h.literal('readme.txt'),), (h.name('document'),)))
    branch.append(wrapped)
    get_branch = h.stmt('if', (h.x('binary', h.member(h.name('incoming'), 'method'), h.literal('GET'), name='Eq'),),
                        body=(h.stmt('return', (h.literal('ready'),)),), alternate=tuple(branch))
    authorized = h.stmt('if', (h.member(h.member(h.name('incoming'), 'user'), 'is_authenticated'),), body=(get_branch,))
    f = h.define('read_document', ('incoming',), (authorized, h.stmt('return', (h.literal('login'),))))
    package = material_unit('sample/__init__.py', '')
    routes = material_unit('sample/routes.py', 'from django.urls import path\nfrom . import handlers\n')
    routes.import_('path', 'django.urls', 'path'); routes.import_('handlers', None, 'handlers', level=1)
    routes.body.append(routes.stmt('eval', (routes.call(routes.name('path'), routes.literal('/readme'),
                                                       routes.member(routes.name('handlers'), 'read_document')),)))
    p = Program((package.finish(), h.finish(), routes.finish()))
    c, budget = catalogue(), Budget(); b = ModelBindings(p, c, budget)
    permit = SourcePermit(tuple(sorted(h.source.prepared.binding.items())),
                          frozenset((u.source.path, u.source.sha256, u.source.language) for u in p.units), 'e0012-author-ir/1')
    engine = RuleEngine(b.transform(), permit, budget, c, b); result = engine.run()
    entries = {u.source.path: {'path': u.source.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256} for u in p.units}
    rows, _, gaps = candidates(engine, c, ('native.path',), entries,
                               {u.source.path: u.source.raw for u in p.units}, SimpleNamespace(workspace='author', snapshot_id='author'))
    return rows, gaps, engine, result, f, root_call, opened


class TryPathTests(unittest.TestCase):
    def test_source_before_try_unknown_dirname_join_open_then_reassignment_retains_path(self):
        rows, _, engine, result, fn, root, opened = analyze()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['rule_id'], 'native.path')
        self.assertTrue(any(site == opened.id for caller, context, site in engine.sinks))
        self.assertTrue(rows[0]['evidence']['paths'])
        self.assertTrue(any('python_module_file_context_assumed' in s.unknowns for s in engine.evidence.values()))
        self.assertIn('known_path_source_support_under_top', rows[0]['evidence']['gaps'])
        self.assertIn('file_path_containment_not_proven', rows[0]['evidence']['gaps'])
        self.assertFalse(rows[0]['evidence']['security_confirmation'])
        self.assertTrue(any('unknown_callee' in s.reasons for s in result.functions if s.function_id == fn.id))

    def test_unknown_dirname_with_literal_argument_is_not_the_early_stop(self):
        # 普通未知调用有正常/异常两分支；不将dirname当纯函数或安全净化。
        rows, _, engine, _, _, _, opened = analyze(unknown_root=True)
        self.assertEqual(len(rows), 1)
        self.assertTrue(any(site == opened.id for caller, context, site in engine.sinks))
        self.assertIn('unknown_callee', rows[0]['evidence']['gaps'])

    def test_arbitrary_unbound_argument_still_blocks_try_normal_sink(self):
        rows, _, engine, _, _, _, opened = analyze(reference='missing_module_name')
        self.assertEqual(rows, [])
        self.assertFalse(any(site == opened.id for caller, context, site in engine.sinks))

    def test_constant_path_is_not_external_source_candidate(self):
        self.assertEqual(analyze(constant=True)[0], [])

    def test_source_reassigned_to_normal_literal_before_join_is_not_candidate(self):
        self.assertEqual(analyze(source_rebound=True)[0], [])

    def test_explicit_return_or_raise_does_not_revive_abrupt_normal_edge(self):
        for kind in ('return', 'raise'):
            with self.subTest(kind=kind):
                rows, _, engine, _, _, _, opened = analyze(early=kind)
                self.assertEqual(rows, [])
                self.assertFalse(any(site == opened.id for caller, context, site in engine.sinks))

    def test_original_rc4_identity_and_static_binding_are_not_sink_visit_receipts(self):
        root = Path(__file__).resolve().parents[4]
        task = root/'runtime/security/v1/tasks/st-524ad02653ea5a47a1536a76631a47e2'
        p = json.loads((task/'result.json').read_text('utf-8'))['project_analysis']
        fn = next(f for f in p['functions'] if f['path'] == 'introduction/views.py' and f['name'] == 'ssrf_lab')
        self.assertEqual(fn['entry_role'], 'request_handler')
        calls = [x for x in p['calls'] if x['caller'] == fn['id']]
        opened = next(x for x in calls if x['target_api'] == 'builtin.open')
        self.assertEqual((opened['resolution'], opened['span']['start_line']), ('model_bound', 918))
        self.assertFalse(any(g.get('call_id') == opened['id'] and g['kind'] == 'binding_ambiguity' for g in p['gaps']))
        raw = (task/'job/source/introduction/views.py').read_bytes()
        f = next(x for x in p['files'] if x['path'] == 'introduction/views.py')
        self.assertEqual((len(raw), sha256(raw).hexdigest()), (f['bytes'], f['sha256']))
