"""原创良性资料的手工IR→实际求解→候选；不替代目标lower或原生运行。"""
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace
import unittest

from security_engine.source import prepare_owned
from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates
from security_engine.semantics.ir import Origin, Program, SourcePermit, Diagnostic
from security_engine.semantics.limits import Budget
from ..e0007.support import Unit


MATERIAL = '''import os
import requests
def read_document(incoming):
    document = incoming.POST["document"]
    location = os.path.join("/srv/documents", document)
    return open(location)
def read_remote(incoming):
    destination = incoming.POST["destination"]
    return requests.get(destination)
'''


def material_unit(path, raw):
    u = Unit(path)
    data = raw.encode('utf-8')
    binding = dict(u.source.prepared.binding)
    ref = {**binding, 'schema': 'se.content_ref/1', 'protocol_version': '1.0.0-rc1',
           'content_id': u.source.content.as_dict()['content_id'],
           'bytes': len(data), 'sha256': sha256(data).hexdigest()}
    u.source = prepare_owned({**binding, 'files': [{'path': path, 'language_hint': 'python', 'content_ref': ref}]}, path, data)
    u.origin = Origin('file', path, u.source.sha256)
    return u


def at(u, text):
    # 跨度只引用本文件内原创资料原字节；不凭旧行号生成目标工程证据。
    start = u.source.data.index(text.encode('utf-8'))
    u.origin = Origin('span', u.path, u.source.sha256,
                      tuple(u.source.span(start, start + len(text.encode('utf-8'))).items()))


class FlowProjectionTests(unittest.TestCase):
    def analyze(self, *, register=True, constant=False, rebound=False, decorated=False, partial=False):
        package = material_unit('example/__init__.py', '')
        raw = MATERIAL
        if constant:
            raw = raw.replace('incoming.POST["document"]', '"/srv/documents/readme.txt"').replace(
                'incoming.POST["destination"]', '"https://example.invalid/readme"')
        if rebound:
            raw = raw.replace('    document = ', '    incoming = {}\n    document = ').replace(
                '    destination = ', '    incoming = {}\n    destination = ')
        h = material_unit('example/handlers.py', raw)
        h.import_('os', 'os', namespace=True); h.import_('requests', 'requests', namespace=True)
        body = []
        for name, key, sink in [('read_document', 'document', 'open'), ('read_remote', 'destination', 'requests.get')]:
            at(h, ('"/srv/documents/readme.txt"' if key == 'document' else '"https://example.invalid/readme"')
               if constant else 'incoming.POST["' + key + '"]')
            source = h.literal('/srv/documents/readme.txt' if key == 'document' else 'https://example.invalid/readme') if constant else h.x(
                'field', h.member(h.name('incoming'), 'POST'), h.literal(key))
            body = [h.stmt('assign', (source,), (h.name(key),))]
            if rebound:
                body.insert(0, h.stmt('assign', (h.obj(),), (h.name('incoming'),)))
            if key == 'document':
                at(h, 'os.path.join("/srv/documents", document)')
                joined = h.call(h.member(h.member(h.name('os'), 'path'), 'join'), h.literal('/srv/documents'), h.name(key))
                body.append(h.stmt('assign', (joined,), (h.name('location'),)))
                at(h, 'open(location)'); call = h.call(h.name('open'), h.name('location'))
            else:
                at(h, 'requests.get(destination)'); call = h.call(h.member(h.name('requests'), 'get'), h.name(key))
            body.append(h.stmt('return', (call,)))
            f = h.define(name, ('incoming',), tuple(body))
            if decorated:
                h.functions[-1] = replace(f, unknowns=('decorator_replacement_unknown',))
        r = material_unit('example/routes.py', 'from django.urls import path\nfrom . import handlers\n')
        r.import_('path', 'django.urls', 'path'); r.import_('handlers', None, 'handlers', level=1)
        if register:
            for name in ('read_document', 'read_remote'):
                r.body.append(r.stmt('eval', (r.call(r.name('path'), r.literal('/readme'), r.member(r.name('handlers'), name)),)))
        child = h.finish('partial' if partial else 'complete')
        if partial:
            child = replace(child, diagnostics=(Diagnostic('expression_unsupported', h.origin),))
        p = Program((package.finish(), child, r.finish()))
        c, budget = catalogue(), Budget()
        b = ModelBindings(p, c, budget); transformed = b.transform()
        permit = SourcePermit(tuple(sorted(h.source.prepared.binding.items())),
                              frozenset((u.source.path, u.source.sha256, u.source.language) for u in p.units), 'e0011-author-ir/1')
        engine = RuleEngine(transformed, permit, budget, c, b); result = engine.run()
        entries = {u.source.path: {'path': u.source.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256} for u in p.units}
        data = {u.source.path: u.source.raw for u in p.units}
        rows, _, gaps = candidates(engine, c, ('native.path', 'native.ssrf'), entries, data,
                                    SimpleNamespace(workspace='author-only', snapshot_id='author-only'))
        return rows, gaps, b, result

    def test_two_real_shape_assignment_chains_reach_actual_conditional_candidates(self):
        rows, _, _, _ = self.analyze()
        self.assertEqual({r['rule_id'] for r in rows}, {'native.path', 'native.ssrf'})
        for row in rows:
            self.assertEqual(row['classification'], 'candidate_only')
            self.assertFalse(row['evidence']['security_confirmation'])
            self.assertTrue(row['evidence']['paths'])
            self.assertTrue(any(s['operation'] == 'rule_source' for p in row['evidence']['paths'] for s in p))
            self.assertIn('incoming.POST', MATERIAL.encode()[row['input_location']['start']['offset']:row['input_location']['end']['offset']].decode())

    def test_partial_unit_does_not_erase_precise_supported_chains(self):
        rows, _, _, _ = self.analyze(partial=True)
        self.assertEqual({r['rule_id'] for r in rows}, {'native.path', 'native.ssrf'})

    def test_constant_paths_and_destinations_do_not_become_external_candidates(self):
        self.assertEqual(self.analyze(constant=True)[0], [])

    def test_unregistered_or_rebound_request_stays_unknown_without_candidate(self):
        for kwargs in ({'register': False}, {'rebound': True}):
            with self.subTest(**kwargs):
                rows, _, b, _ = self.analyze(**kwargs)
                self.assertEqual(rows, []); self.assertFalse(b.sources)

    def test_unknown_decorator_conditions_and_original_unknown_are_not_discarded(self):
        rows, _, b, _ = self.analyze(decorated=True)
        self.assertEqual({r['rule_id'] for r in rows}, {'native.path', 'native.ssrf'})
        for row in rows:
            self.assertTrue(any('装饰器替换/透传未证实' in c for c in row['conditions']))
        self.assertTrue(all('decorator_replacement_unknown' in f.unknowns
                            for f in b.functions.values() if f.name.startswith('read_')))

    def test_original_failure_references_prove_parent_plus_child_and_unbound_entries(self):
        # 仅核真实失败工件和字节；上面的工程求解绝不被标作该目标重新解析或验收。
        root = Path(__file__).resolve().parents[4]
        task = root/'runtime/security/v1/tasks/st-b622de8b610559a6bcf8258f211ec40d'
        original = json.loads((task/'result.json').read_text('utf-8'))['project_analysis']
        imp = next(i for i in original['imports'] if i['path'] == 'introduction/urls.py' and i['local'] == 'views')
        self.assertEqual(imp['targets'], ['introduction/__init__.py', 'introduction/views.py'])
        names = {'ssrf_lab', 'ssrf_lab2'}
        handlers = [f for f in original['functions'] if f['path'] == 'introduction/views.py' and f['name'] in names]
        self.assertEqual(len(handlers), 2); self.assertTrue(all(f['entry_role'] == 'function' for f in handlers))
        for path in ('introduction/__init__.py', 'introduction/urls.py', 'introduction/views.py'):
            entry = next(f for f in original['files'] if f['path'] == path)
            data = (task/'job/source'/path).read_bytes()
            self.assertEqual((len(data), sha256(data).hexdigest()), (entry['bytes'], entry['sha256']))
