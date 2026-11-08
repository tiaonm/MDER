"""真实HTTP角色→解析容器→索引/字符串→受限sink的原创IR正常流程，不运行源码。"""
import ast
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates
from security_engine.rules.python_http import collect
from security_engine.semantics.ir import SourcePermit, Origin
from security_engine.semantics.limits import Budget
from verification.security_engine_v2.e0007.support import program
from .test_python_http import owned, locate, class_

TEXT = '''from http.server import BaseHTTPRequestHandler, HTTPServer
import urllib.parse as parseOps
import subprocess as processes
class StreamPanel(BaseHTTPRequestHandler):
    def do_REVIEW(current):
        parts = parseOps.urlparse(current.path)
        entries = parseOps.parse_qs(parts.query)
        ticket = entries["ticket"][0]
        command = "".join(ticket)
        return processes.check_output(command, shell=True)
running = HTTPServer(("127.0.0.1", 0), StreamPanel)
'''


def pipeline(mode='input'):
    text = TEXT.replace('shell=True', 'shell=False') if mode == 'shell_false' else TEXT
    if mode == 'fixed':
        text = text.replace('"".join(ticket)', '"approved operation"')
    if mode == 'overwritten_path':
        text = text.replace('        parts =', '        current.path = "approved path"\n        parts =')
    u = owned(text, 'author_request_pipeline.py')
    u.import_('BaseHTTPRequestHandler', 'http.server', 'BaseHTTPRequestHandler')
    u.import_('HTTPServer', 'http.server', 'HTTPServer')
    u.import_('parseOps', 'urllib.parse', namespace=True)
    u.import_('processes', 'subprocess', namespace=True)
    saved = {}

    def body(unit, _name):
        rows = []
        if mode == 'overwritten_path':
            unit.origin = locate(unit, 'current.path = "approved path"')
            rows.append(unit.stmt('assign', (unit.literal('approved path'),),
                                  (unit.member(unit.name('current'), 'path'),)))
        # 精确取本次parse调用里的RHS读取，不能误用前一赋值LHS的同名文本位置。
        call_start = unit.source.data.index(b'parseOps.urlparse(current.path)')
        source_start = unit.source.data.index(b'current.path', call_start)
        unit.origin = Origin('span', unit.path, unit.source.sha256,
            tuple(unit.source.span(source_start, source_start + len(b'current.path')).items()))
        source = unit.member(unit.name('current'), 'path')
        unit.origin = locate(unit, 'parseOps.urlparse(current.path)')
        parsed = unit.call(unit.member(unit.name('parseOps'), 'urlparse'), source)
        rows.append(unit.stmt('assign', (parsed,), (unit.name('parts'),)))
        unit.origin = locate(unit, 'parseOps.parse_qs(parts.query)')
        qs = unit.call(unit.member(unit.name('parseOps'), 'parse_qs'), unit.member(unit.name('parts'), 'query'))
        rows.append(unit.stmt('assign', (qs,), (unit.name('entries'),)))
        unit.origin = locate(unit, 'entries["ticket"][0]')
        ticket = unit.x('field', unit.x('field', unit.name('entries'), unit.literal('ticket')),
                        unit.x('literal', atom=('int', 0)))
        rows.append(unit.stmt('assign', (ticket,), (unit.name('ticket'),)))
        unit.origin = locate(unit, '"approved operation"' if mode == 'fixed' else '"".join(ticket)')
        joined = unit.literal('approved operation') if mode == 'fixed' else unit.call(
            unit.member(unit.literal(''), 'join'), unit.name('ticket'))
        rows.append(unit.stmt('assign', (joined,), (unit.name('command'),)))
        unit.origin = locate(unit, 'processes.check_output(command, shell=' + ('False)' if mode == 'shell_false' else 'True)'))
        call = unit.call(unit.member(unit.name('processes'), 'check_output'), unit.name('command'),
                         unit.x('literal', atom=('bool', mode != 'shell_false')), labels=('', 'shell'))
        rows.append(unit.stmt('return', (call,)))
        saved.update(source=source, sink=call, parsed=parsed, qs=qs)
        # 手工IR的ClassBody仍须指向真实class头；表达式point不得污染构造辅助器的类Origin。
        unit.origin = locate(unit, 'class StreamPanel')
        return rows

    identity = class_(u, 'StreamPanel', u.name('BaseHTTPRequestHandler'),
                      method_names=('do_REVIEW',), body_factory=body)
    u.origin = locate(u, 'HTTPServer(("127.0.0.1", 0), StreamPanel)')
    u.assign('running', u.call(u.name('HTTPServer'), u.literal('local endpoint'), u.name('StreamPanel')))
    p, cat, budget = program(u), catalogue(), Budget()
    facts = {u.path: {'python_http': collect(ast.parse(text), budget)}}
    bound = ModelBindings(p, cat, budget, facts)
    permit = SourcePermit(tuple(sorted(u.source.prepared.binding.items())),
        frozenset(((u.path, u.source.sha256, 'python'),)), 'e0016-original-http-pipeline/1')
    engine = RuleEngine(bound.transform(), permit, budget, cat, bound)
    engine.run()
    raw = u.source.raw
    rows, _, _ = candidates(engine, cat, ('native.command',),
        {u.path: {'path': u.path, 'bytes': len(raw), 'sha256': u.source.sha256}}, {u.path: raw},
        SimpleNamespace(workspace='author', snapshot_id='author'))
    return u, bound, engine, rows, saved, identity


class HttpPipelineTests(unittest.TestCase):
    def test_registered_http_source_through_real_modeled_containers_and_join_reaches_sink(self):
        _, bound, engine, rows, saved, _ = pipeline()
        self.assertTrue(rows)
        self.assertEqual(bound.calls[saved['sink'].id]['target'], 'subprocess.check_output')
        self.assertTrue(any(r.site == saved['sink'].id for _, r in engine.sinks.values()))
        self.assertTrue(all(row['evidence']['paths'] and any(s['operation'] == 'rule_source'
            for path in row['evidence']['paths'] for s in path) for row in rows))
        self.assertTrue(all(row['source_token'] in bound.sources for row in rows))

    def test_shell_false_does_not_become_command_injection(self):
        _, bound, _, rows, saved, _ = pipeline('shell_false')
        self.assertIn(saved['sink'].id, bound.calls)
        self.assertEqual(rows, [])

    def test_fixed_command_does_not_inherit_unused_parsed_input(self):
        _, _, _, rows, _, _ = pipeline('fixed')
        self.assertEqual(rows, [])

    def test_request_path_write_protection_cannot_be_bypassed_by_qualified_string_fallback(self):
        _, bound, _, rows, saved, _ = pipeline('overwritten_path')
        self.assertFalse(any(s['origin'] == saved['source'].origin for s in bound.sources.values()))
        self.assertEqual(rows, [])
