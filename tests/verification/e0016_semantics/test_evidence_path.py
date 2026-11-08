"""原创路径组合的实际求值支撑：TOP保留，逻辑缺省值只沿真实返回来源。"""
from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates, widened_path_support
from security_engine.semantics.ir import Origin, Program, SourcePermit
from security_engine.semantics.limits import Budget
from security_engine.source import prepare_owned
from verification.security_engine_v2.e0007.support import Unit


ORIGINAL = '''const pathApi = require("path");
const fileApi = require("fs");
const shelf = require("express").Router();
const configuredRoot = readLocalPreference();
function replyWithDocument(requestPacket, replyPacket) {
  const requestedName = requestPacket.query.document || "index.txt";
  const selectedPath = pathApi.join(configuredRoot, requestedName);
  return fileApi.readFile(selectedPath);
}
shelf.get("/document", replyWithDocument);
module.exports = shelf;
'''


def point(unit, text):
    raw = text.encode('utf-8')
    start = unit.source.data.index(raw)
    unit.origin = Origin('span', unit.path, unit.source.sha256,
        tuple(unit.source.span(start, start + len(raw)).items()))


def shape(mode='input'):
    """仅搭私有IR；不调用lower、模块载入器或待审源码。"""
    text = ORIGINAL
    if mode == 'fixed':
        text = text.replace('requestPacket.query.document || "index.txt"', '"approved.txt"')
    elif mode == 'unreached':
        text = text.replace('requestPacket.query.document || "index.txt"', 'true || requestPacket.query.document')
    elif mode == 'opaque':
        # 未建模映射是真实已提供的形参，而非确定未声明的外部名字；保留正常未知调用路径。
        text = text.replace('function replyWithDocument(requestPacket, replyPacket) {',
                            'function replyWithDocument(requestPacket, replyPacket, opaqueMap) {')
        text = text.replace('const selectedPath = pathApi.join', 'const selectedPath = opaqueMap(pathApi.join')
        text = text.replace('configuredRoot, requestedName);', 'configuredRoot, requestedName));')
    elif mode == 'reassigned':
        text = text.replace('  const selectedPath', '  requestedName = "approved.txt";\n  const selectedPath')
        text = text.replace('const requestedName', 'let requestedName')
    unit = Unit('author_path_support.js', 'javascript')
    raw, binding = text.encode('utf-8'), dict(unit.source.prepared.binding)
    ref = {**unit.source.content.as_dict(), 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}
    unit.source = prepare_owned({**binding, 'files': [
        {'path': unit.path, 'language_hint': 'javascript', 'content_ref': ref}]}, unit.path, raw)
    unit.origin = Origin('file', unit.path, unit.source.sha256)
    unit.import_('pathApi', 'path', namespace=True)
    unit.import_('fileApi', 'fs', namespace=True)
    unit.assign('shelf', unit.call(unit.member(
        unit.call(unit.name('require'), unit.literal('express')), 'Router')))
    point(unit, 'readLocalPreference()')
    unit.assign('configuredRoot', unit.call(unit.name('readLocalPreference')))

    source_text = 'requestPacket.query.document'
    point(unit, '"approved.txt"' if mode == 'fixed' else source_text)
    source = unit.member(unit.member(unit.name('requestPacket'), 'query'), 'document')
    if mode == 'fixed':
        chosen = unit.literal('approved.txt')
    elif mode == 'unreached':
        chosen = unit.x('logical', unit.x('literal', atom=('bool', True)), source, name='||')
    else:
        chosen = unit.x('logical', source, unit.literal('index.txt'), name='||')
    name_decl = unit.stmt('declare', (chosen,), (unit.name('requestedName'),),
                          labels=('let' if mode == 'reassigned' else 'const',))
    rows = [name_decl]
    if mode == 'reassigned':
        point(unit, 'requestedName = "approved.txt"')
        rows.append(unit.stmt('assign', (unit.literal('approved.txt'),), (unit.name('requestedName'),)))
    point(unit, 'pathApi.join(configuredRoot, requestedName)')
    joined = unit.call(unit.member(unit.name('pathApi'), 'join'), unit.name('configuredRoot'),
                       unit.name('requestedName'))
    carried = unit.call(unit.name('opaqueMap'), joined) if mode == 'opaque' else joined
    rows.append(unit.stmt('declare', (carried,), (unit.name('selectedPath'),), labels=('const',)))
    point(unit, 'fileApi.readFile(selectedPath)')
    sink = unit.call(unit.member(unit.name('fileApi'), 'readFile'), unit.name('selectedPath'))
    rows.append(unit.stmt('return', (sink,)))
    parameters = ('requestPacket', 'replyPacket', 'opaqueMap') if mode == 'opaque' else ('requestPacket', 'replyPacket')
    fn = unit.define('replyWithDocument', parameters, rows)
    point(unit, 'shelf.get("/document", replyWithDocument)')
    route = unit.call(unit.member(unit.name('shelf'), 'get'), unit.literal('/document'), unit.name('replyWithDocument'))
    unit.body.append(unit.stmt('eval', (route,)))
    p, cat, budget = Program((unit.finish(),)), catalogue(), Budget()
    bound = ModelBindings(p, cat, budget)
    permit = SourcePermit(tuple(sorted(unit.source.prepared.binding.items())),
        frozenset(((unit.path, unit.source.sha256, 'javascript'),)), 'e0016-original-path-support/1')
    engine = RuleEngine(bound.transform(), permit, budget, cat, bound)
    engine.run()
    entries = {unit.path: {'path': unit.path, 'bytes': len(raw), 'sha256': unit.source.sha256}}
    data = {unit.path: raw}
    actual = [request for _, request in engine.sinks.values() if request.site == sink.id]
    output, _, _ = candidates(engine, cat, ('native.path',), entries, data,
        SimpleNamespace(workspace='author-e0016', snapshot_id='author-e0016'))
    return unit, fn, sink, bound, engine, entries, data, actual, output


class PathLogicalSupportTests(unittest.TestCase):
    def test_actual_registered_path_model_recovers_only_real_logical_input_without_narrowing_value(self):
        _, _, _, bound, engine, entries, data, actual, rows = shape()
        self.assertTrue(actual)
        before = actual[0].arguments[0]
        recovered, gaps = widened_path_support(engine, actual[0], 0, entries, data)
        self.assertFalse(gaps)
        self.assertTrue(recovered)
        self.assertTrue(set(recovered) <= bound.sources.keys())
        self.assertTrue(all(paths and all(any(step['operation'] == 'logical' for step in path)
            for path in paths) for paths, _ in recovered.values()))
        self.assertEqual(actual[0].arguments[0], before)
        self.assertTrue(rows)
        self.assertTrue(all(row['classification'] == 'candidate_only' for row in rows))
        self.assertFalse(any(row['evidence']['security_confirmation'] for row in rows))

    def test_fixed_name_has_no_named_input_candidate_or_restored_support(self):
        _, _, _, _, engine, entries, data, actual, rows = shape('fixed')
        self.assertTrue(actual)
        recovered, _ = widened_path_support(engine, actual[0], 0, entries, data)
        self.assertEqual(recovered, {})
        self.assertEqual(rows, [])

    def test_unreached_short_circuit_source_is_not_recovered_from_registered_site(self):
        _, _, _, _, engine, entries, data, actual, rows = shape('unreached')
        self.assertTrue(actual)
        recovered, _ = widened_path_support(engine, actual[0], 0, entries, data)
        self.assertEqual(recovered, {})
        self.assertEqual(rows, [])

    def test_reassignment_to_fixed_name_does_not_recover_stale_definition(self):
        _, _, _, _, engine, entries, data, actual, rows = shape('reassigned')
        self.assertTrue(actual)
        recovered, _ = widened_path_support(engine, actual[0], 0, entries, data)
        self.assertEqual(recovered, {})
        self.assertEqual(rows, [])

    def test_unknown_mapping_between_model_and_sink_cannot_restore_known_path_source(self):
        _, _, _, _, engine, entries, data, actual, _ = shape('opaque')
        self.assertTrue(actual)
        recovered, gaps = widened_path_support(engine, actual[0], 0, entries, data)
        self.assertEqual(recovered, {})
        self.assertIn('path_known_source_support_not_closed', gaps)

    def test_exact_model_identity_cannot_be_replaced_by_same_shaped_descriptor(self):
        _, _, _, _, engine, entries, data, actual, _ = shape()
        for key, (descriptor, request) in tuple(engine.model_calls.items()):
            if descriptor['role'] == 'flow':
                engine.model_calls[key] = ({**descriptor, 'id': 'unapproved.same-shape'}, request)
        recovered, _ = widened_path_support(engine, actual[0], 0, entries, data)
        self.assertEqual(recovered, {})

    def test_missing_precise_source_span_does_not_fabricate_a_recovered_path(self):
        _, _, _, _, engine, entries, data, actual, _ = shape()
        for key, step in tuple(engine.evidence.items()):
            if step.operation == 'rule_source':
                engine.evidence[key] = replace(step, origin=replace(step.origin, kind='file'))
        recovered, _ = widened_path_support(engine, actual[0], 0, entries, data)
        self.assertEqual(recovered, {})

    def test_logical_top_does_not_grant_unbounded_source_recovery(self):
        _, _, _, _, engine, entries, data, actual, _ = shape()
        for key, step in tuple(engine.evidence.items()):
            if step.operation == 'logical':
                engine.evidence[key] = replace(step, sources=frozenset(('*',)))
        recovered, _ = widened_path_support(engine, actual[0], 0, entries, data)
        self.assertEqual(recovered, {})
