"""绑定→规划→发布的私有IR正反例；不调用lower或执行资料中的任何API。"""
from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace
import unittest

from engine_protocol.project import LIMITS
from security_engine.development.catalogue_i3 import catalogue
from security_engine.project.build import index, finish
from security_engine.project.planner import plan
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates
from security_engine.rules.runner import publication_rules
from security_engine.semantics.ir import Origin, Program, SourcePermit
from security_engine.semantics.limits import Budget
from security_engine.source import prepare_owned
from verification.security_engine_v2.e0007.support import Unit


FOUR = ('native.sql', 'native.ssrf', 'native.command', 'native.path')
MATERIAL = '''from flask import request as incoming
import sqlite3
import requests
import subprocess
def document():
    value = incoming.args["value"]
    return open(value)
def outbound():
    value = incoming.args["value"]
    return requests.get(value)
def command():
    value = incoming.args["value"]
    return subprocess.run(value, shell=True)
def query():
    value = incoming.args["value"]
    connection = sqlite3.connect(":memory:")
    return connection.execute(value)
'''


def material_unit(path, text):
    u = Unit(path); raw = text.encode('utf-8'); binding = dict(u.source.prepared.binding)
    content = {**u.source.content.as_dict(), 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}
    u.source = prepare_owned({**binding, 'files': [{'path': path, 'language_hint': 'python', 'content_ref': content}]}, path, raw)
    u.origin = Origin('file', path, u.source.sha256)
    return u


def point(u, expression, function):
    # 同形来源节点按真实函数区域定位，不拿第一处跨度套给所有函数。
    begin = u.source.data.index(('def ' + function + '(').encode('utf-8'))
    lo = u.source.data.index(expression.encode('utf-8'), begin)
    u.origin = Origin('span', u.path, u.source.sha256,
                      tuple(u.source.span(lo, lo + len(expression.encode('utf-8'))).items()))


def four_family_unit(*, constant=False, rewritten=False, ordinary=False, query_parameters=False, structured_outbound=False):
    text = MATERIAL.replace('incoming.args["value"]', '"readme"') if constant else MATERIAL
    if rewritten:text=text.replace('import subprocess\n', 'import subprocess\nrequests.get = "replacement"\n')
    if ordinary:text=text.replace('import subprocess\n', 'import subprocess\nrequests = {}\n')
    if query_parameters:text=text.replace('connection.execute(value)', 'connection.execute("SELECT ?", (value,))')
    if structured_outbound:text=text.replace('requests.get(value)', 'requests.get({"headers": value})')
    u = material_unit('pipeline.py', text)
    u.import_('incoming', 'flask', 'request')
    for name in ('sqlite3', 'requests', 'subprocess'):
        u.import_(name, name, namespace=True)
    if rewritten:
        u.body.append(u.stmt('assign', (u.literal('replacement'),), (u.member(u.name('requests'), 'get'),)))
    if ordinary:
        u.assign('requests', u.obj())
    for name, api in (('document', 'open'), ('outbound', 'requests.get'), ('command', 'subprocess.run'), ('query', 'connection.execute')):
        point(u, '"readme"' if constant else 'incoming.args["value"]', name)
        # 使用既有注册Flask来源，不能把builtin拼写允许误当成来源模型已存在。
        value = u.literal('readme') if constant else u.x('field', u.member(u.name('incoming'), 'args'), u.literal('value'))
        body = [u.stmt('assign', (value,), (u.name('value'),))]
        if name == 'query':
            point(u, 'sqlite3.connect(":memory:")', name)
            connected = u.call(u.member(u.name('sqlite3'), 'connect'), u.literal(':memory:'))
            body.append(u.stmt('assign', (connected,), (u.name('connection'),)))
        call_text = api + '(value' + (', shell=True)' if name == 'command' else ')')
        if name == 'query' and query_parameters:call_text='connection.execute("SELECT ?", (value,))'
        if name == 'outbound' and structured_outbound:call_text='requests.get({"headers": value})'
        point(u, call_text, name)
        callee = u.name(api) if '.' not in api else u.member(u.name(api.split('.')[0]), api.split('.')[1])
        args, labels = [u.name('value')], ['']
        if name == 'query' and query_parameters:
            args, labels = [u.literal('SELECT ?'), u.x('array', u.name('value'))], ['', '']
        if name == 'outbound' and structured_outbound:
            args = [u.obj(headers=u.name('value'))]
        if name == 'command':
            args.append(u.x('literal', atom=('bool', True))); labels.append('shell')
        body.append(u.stmt('return', (u.call(callee, *args, labels=labels),)))
        u.define(name, (), tuple(body))
    return u


def bind_units(*units, selected=FOUR):
    p = Program(tuple(u.finish() for u in units)); c, budget = catalogue(), Budget()
    b = ModelBindings(p, c, budget); transformed = b.transform()
    binding = dict(p.units[0].source.prepared.binding)
    inventory = [{'path': u.source.path, 'bytes': len(u.source.raw), 'sha256': u.source.sha256} for u in p.units]
    coverage = [{**r, 'language': 'python', 'state': 'complete', 'reasons': []} for r in inventory]
    job = SimpleNamespace(selected_rules=tuple(selected), task_id='planning-author', workspace=binding['workspace_id'],
        project_id=binding['project_id'], snapshot_id=binding['snapshot_id'], composition_sha256='c'*64,
        rule_pack_sha256=c.rule_sha, model_pack_sha256=c.model_sha,
        files=tuple({**row, 'language': 'python'} for row in inventory))
    return b, transformed, c, job, inventory, coverage


class PlanningPipelineTests(unittest.TestCase):
    def facts(self, prepared):
        b, _, _, job, inventory, coverage = prepared
        return index(b, coverage, job, inventory)

    def rule_set(self, facts):
        return {r for p in facts['plans'] if p['execution'] == 'scheduled_native' for r in p['rule_ids']}

    def projected(self, prepared, facts):
        b, transformed, c, job, inventory, _ = prepared
        permit = SourcePermit(tuple(sorted(b.program.units[0].source.prepared.binding.items())),
            frozenset((u.source.path, u.source.sha256, u.source.language) for u in b.program.units), 'e0013-author-ir/1')
        engine = RuleEngine(transformed, permit, b.budget, c, b); engine.run()
        rows = candidates(engine, c, publication_rules(facts, job.selected_rules), {r['path']: r for r in inventory},
                          {u.source.path: u.source.raw for u in b.program.units}, job)[0]
        return rows

    def test_four_real_bound_families_are_scheduled_without_finding_count(self):
        prepared = bind_units(four_family_unit())
        facts = self.facts(prepared)
        self.assertEqual(self.rule_set(facts), set(FOUR))
        known = {c['id'] for c in facts['calls']}
        self.assertTrue(all(set(p['api_calls']) <= known for p in facts['plans']))

    def test_inventory_planning_does_not_change_actual_candidate_publication(self):
        prepared = bind_units(four_family_unit())
        b, transformed, c, job, inventory, _ = prepared
        permit = SourcePermit(tuple(sorted(b.program.units[0].source.prepared.binding.items())),
            frozenset((u.source.path, u.source.sha256, u.source.language) for u in b.program.units), 'e0013-author-ir/1')
        engine = RuleEngine(transformed, permit, b.budget, c, b); engine.run()
        entries = {r['path']: r for r in inventory}
        data = {u.source.path: u.source.raw for u in b.program.units}
        without = candidates(engine, c, publication_rules(None, job.selected_rules), entries, data, job)[0]
        facts = self.facts(prepared)
        with_map = candidates(engine, c, publication_rules(facts, job.selected_rules), entries, data, job)[0]
        self.assertEqual({r['rule_id'] for r in without}, set(FOUR))
        self.assertEqual({r['fingerprint'] for r in with_map}, {r['fingerprint'] for r in without})

    def test_normal_constants_do_not_cancel_applicable_plan_or_create_candidates(self):
        prepared = bind_units(four_family_unit(constant=True)); facts = self.facts(prepared)
        self.assertEqual(self.rule_set(facts), set(FOUR))
        b, transformed, c, job, inventory, _ = prepared
        permit = SourcePermit(tuple(sorted(b.program.units[0].source.prepared.binding.items())),
            frozenset((u.source.path, u.source.sha256, u.source.language) for u in b.program.units), 'e0013-author-ir/1')
        engine = RuleEngine(transformed, permit, b.budget, c, b); engine.run()
        rows = candidates(engine, c, publication_rules(facts, job.selected_rules), {r['path']: r for r in inventory},
                          {u.source.path: u.source.raw for u in b.program.units}, job)[0]
        self.assertEqual(rows, [])

    def test_unselected_bound_family_is_not_scheduled_or_published(self):
        prepared = bind_units(four_family_unit(), selected=('native.path',))
        facts = self.facts(prepared)
        self.assertEqual(self.rule_set(facts), {'native.path'})
        self.assertEqual(publication_rules(facts, FOUR), ['native.path'])
        sql = next(p for p in facts['plans'] if p['family'] == 'sql')
        self.assertEqual((sql['status'], sql['execution']), ('requires_input', 'not_scheduled'))

    def test_selected_without_actual_bound_interface_is_not_forced_scheduled(self):
        u = material_unit('normal.py', 'def ordinary():\n    return "readme"\n')
        u.define('ordinary', (), (u.stmt('return', (u.literal('readme'),)),))
        facts = self.facts(bind_units(u))
        self.assertEqual(self.rule_set(facts), set())
        self.assertEqual(publication_rules(facts, FOUR), [])

    def test_rewritten_api_does_not_supply_bound_outbound_family(self):
        facts = self.facts(bind_units(four_family_unit(rewritten=True)))
        self.assertEqual(self.rule_set(facts), set(FOUR)-{'native.ssrf'})
        self.assertTrue(any(g['kind'] == 'unresolved_call' for g in facts['gaps']))

    def test_ordinary_same_named_object_does_not_supply_api_identity(self):
        facts = self.facts(bind_units(four_family_unit(ordinary=True)))
        self.assertEqual(self.rule_set(facts), set(FOUR)-{'native.ssrf'})

    def test_bound_query_value_parameters_remain_negative_without_unscheduling_sql(self):
        # 规划观察到execute不等于把values的来源错误投影到查询文本槽。
        prepared = bind_units(four_family_unit(query_parameters=True)); facts = self.facts(prepared)
        self.assertEqual(self.rule_set(facts), set(FOUR))
        self.assertEqual({r['rule_id'] for r in self.projected(prepared, facts)}, set(FOUR)-{'native.sql'})

    def test_unmodelled_request_object_is_not_rescued_by_applicability_plan(self):
        prepared = bind_units(four_family_unit(structured_outbound=True)); facts = self.facts(prepared)
        self.assertEqual(self.rule_set(facts), set(FOUR))
        self.assertEqual({r['rule_id'] for r in self.projected(prepared, facts)}, set(FOUR)-{'native.ssrf'})

    def test_saved_call_cap_does_not_erase_later_actual_bound_rule(self):
        # 用真实公共上限，不临时降低LIMITS或改oracle来制造通过。
        count = LIMITS['calls']
        u = material_unit('many_calls.py', '\n'.join(['ordinary()']*count + ['open(input())'])+'\n')
        u.body.extend(u.stmt('eval', (u.call(u.name('ordinary')),)) for _ in range(count))
        u.body.append(u.stmt('eval', (u.call(u.name('open'), u.call(u.name('input'))),)))
        prepared = bind_units(u); facts = self.facts(prepared)
        self.assertEqual(len(facts['calls']), count)
        self.assertEqual(facts['counts']['calls'], count+2)
        self.assertEqual(self.rule_set(facts), {'native.path'})
        files = next(p for p in facts['plans'] if p['family'] == 'files')
        self.assertEqual(files['api_calls'], [])
        self.assertIn('上限', files['reason'])

    def test_hidden_function_calls_are_counted_and_scheduled_without_dangling_ids(self):
        count = LIMITS['functions']
        text = '\n'.join('def a%04d():\n    ordinary()' % i for i in range(count))
        text += '\ndef zz_target():\n    open(input())\n'
        u = material_unit('many_functions.py', text)
        for i in range(count):
            u.define('a%04d' % i, (), (u.stmt('eval', (u.call(u.name('ordinary')),)),))
        u.define('zz_target', (), (u.stmt('eval', (u.call(u.name('open'), u.call(u.name('input'))),)),))
        prepared = bind_units(u); facts = self.facts(prepared)
        self.assertEqual(len(facts['functions']), count)
        self.assertEqual(facts['counts']['calls'], count+2)
        self.assertEqual(self.rule_set(facts), {'native.path'})
        public_ids = {c['id'] for c in facts['calls']}
        self.assertTrue(all(set(p['api_calls']) <= public_ids for p in facts['plans']))
        b, _, _, job, inventory, coverage = prepared
        body = finish(facts, {'coverage': coverage, 'observations': [], 'analysis_state': 'partial'}, job,
                      {u.source.path: u.source.raw for u in b.program.units}, inventory)
        self.assertIn('functions', body['coverage']['truncated'])
        self.assertIn('calls', body['coverage']['truncated'])
        self.assertEqual(body['coverage']['total_calls'], count+2)
        self.assertEqual(body['execution_rules'], ['native.path'])

    def test_full_binding_facts_still_require_explicit_rule_selection(self):
        rows = plan([], ('native.sql',), [], observed_rules={'native.path'})
        files = next(p for p in rows if p['family'] == 'files')
        self.assertEqual((files['rule_ids'], files['execution']), ([], 'not_scheduled'))
        self.assertEqual(files['status'], 'requires_input')

    def test_publication_intersects_selected_even_if_internal_plan_has_extra_rule(self):
        facts = {'plans': [{'execution': 'scheduled_native', 'rule_ids': list(FOUR)}]}
        self.assertEqual(publication_rules(facts, ('native.path',)), ['native.path'])
