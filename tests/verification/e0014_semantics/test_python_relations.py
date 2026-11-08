"""条件驱动/try接收者/lambda的原创私有IR回归；不调用lower、不执行资料。"""
from dataclasses import replace
from hashlib import sha256
from types import SimpleNamespace
import unittest

from security_engine.development.catalogue_i3 import catalogue
from security_engine.rules.bindings import ModelBindings
from security_engine.rules.engine import RuleEngine
from security_engine.rules.evidence import candidates
from security_engine.rules.runner import publication_rules
from security_engine.project.build import index
from security_engine.semantics.ir import Function, Handler, Origin, Parameter, Program, SourcePermit
from security_engine.semantics.limits import Budget
from security_engine.source import prepare_owned
from verification.security_engine_v2.e0007.support import Unit


def link(unit):
    bindings = ModelBindings(Program((unit.finish(),)), catalogue(), Budget())
    return bindings, bindings.transform()


def choices(unit, drivers=('sqlite3', 'psycopg2'), *, closed=False, main=False):
    rows = []
    for driver in drivers:
        unit.import_('storage', driver, namespace=True)
        rows.append(unit.body.pop())
    if closed:
        body = (unit.stmt('if', (unit.name('backend'),), body=(rows[0],), alternate=tuple(rows[1:])),)
    else:
        # 配置来自未知外部值；非空字符串字面量必真，不能拿它充当独立配置条件。
        body = tuple(unit.stmt('if', (unit.name('backend'),), body=(row,)) for row in rows)
    if main:
        condition = unit.x('compare_chain', unit.name('__name__'), unit.literal('__main__'), labels=('Eq',))
        unit.body.append(unit.stmt('if', (condition,), body=body))
    else:
        unit.body.extend(body)


def receivers(unit, *, mixed=False, loop=False, only_success=False):
    # 每个赋值表达一个实际成功分支；异常不等于分支成功，也不凭try名称创造对象。
    body, fallback = [], []
    for suite in (body, fallback):
        suite.append(unit.stmt('assign', (unit.call(unit.member(unit.name('storage'), 'connect'),
            unit.literal('development')),), (unit.name('connection'),)))
        suite.append(unit.stmt('assign', (unit.call(unit.member(unit.name('connection'), 'cursor')),),
                               (unit.name('cursor'),)))
    if mixed:
        fallback[-1] = unit.stmt('assign', (unit.obj(),), (unit.name('cursor'),))
    handler = Handler(unit.origin, tuple(fallback) if not only_success else (), catch_all=True)
    statement = unit.stmt('try', body=tuple(body), handlers=(handler,))
    unit.body.append(unit.stmt('while', (unit.literal('loop'),), body=(statement,)) if loop else statement)
    return unit.call(unit.member(unit.name('cursor'), 'execute'), unit.literal('SELECT 1'))


def lambda_assignment(unit, name='preserve', *, dynamic=False, conditional=False):
    fid = unit.path + ':lambda:' + str(len(unit.functions))
    value = unit.call(unit.member(unit.name('value'), 'unknown_transform')) if dynamic else unit.name('value')
    if conditional and not dynamic:
        value = unit.x('conditional', unit.name('backend'), value,
                       unit.x('binary', unit.name('value'), unit.literal(' '), name='Add'))
    fn = Function(fid, unit.path, '<lambda>', 'python', unit.module, unit.origin,
                  (Parameter('value', 'positional', unit.origin),), (unit.stmt('return', (value,)),))
    unit.functions.append(fn)
    unit.assign(name, unit.x('function', name=fid))
    return fn


MATERIAL = '''from flask import request as incoming
from deployment_config import backend
if __name__ == "__main__":
    if backend == "a":
        import sqlite3 as storage
    if backend == "b":
        import psycopg2 as storage
    preserve = lambda value: value if backend else value + " "
    try:
        connection = storage.connect("development")
        cursor = connection.cursor()
    except:
        connection = storage.connect("fallback")
        cursor = connection.cursor()
    if incoming.args["alternative"]:
        chosen = incoming.args["query"]
    else:
        chosen = "1"
    cursor.execute(preserve("SELECT {}".format(chosen)))
'''


def pipeline(*, fixed=False, dynamic=False):
    text = MATERIAL
    if fixed:
        text = text.replace('"SELECT {}".format(chosen)', '"SELECT 1".format(chosen)')
    if dynamic:
        text = text.replace('lambda value: value if backend else value + " "', 'lambda value: value.unknown_transform()')
    unit = Unit('conditional_query.py')
    raw, binding = text.encode('utf8'), dict(unit.source.prepared.binding)
    content = {**unit.source.content.as_dict(), 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}
    unit.source = prepare_owned({**binding, 'files': [{'path': unit.path, 'language_hint': 'python',
                                  'content_ref': content}]}, unit.path, raw)

    def point(spelling):
        begin = raw.index(spelling.encode('utf8'))
        unit.origin = Origin('span', unit.path, unit.source.sha256,
            tuple(unit.source.span(begin, begin + len(spelling.encode('utf8'))).items()))

    point('from flask import request as incoming')
    unit.import_('incoming', 'flask', 'request')
    unit.import_('backend', 'deployment_config', 'backend')
    choices(unit)
    point('lambda value: value.unknown_transform()' if dynamic else 'lambda value: value if backend else value + " "')
    wrapper = lambda_assignment(unit, dynamic=dynamic, conditional=True)
    point('storage.connect("development")')
    use = receivers(unit)
    point('incoming.args["alternative"]')
    condition = unit.x('field', unit.member(unit.name('incoming'), 'args'), unit.literal('alternative'))
    point('incoming.args["query"]')
    source = unit.x('field', unit.member(unit.name('incoming'), 'args'), unit.literal('query'))
    unit.body.append(unit.stmt('if', (condition,),
        body=(unit.stmt('assign', (source,), (unit.name('chosen'),)),),
        alternate=(unit.stmt('assign', (unit.literal('1'),), (unit.name('chosen'),)),)))
    format_text = '"SELECT 1".format(chosen)' if fixed else '"SELECT {}".format(chosen)'
    point(format_text)
    text_expr = unit.call(unit.member(unit.literal('SELECT 1' if fixed else 'SELECT {}'), 'format'), unit.name('chosen'))
    point('preserve(' + format_text + ')')
    wrapped = unit.call(unit.name('preserve'), text_expr)
    point('cursor.execute(preserve(' + format_text + '))')
    use = unit.call(unit.member(unit.name('cursor'), 'execute'), wrapped)
    unit.body.append(unit.stmt('eval', (use,)))
    body = tuple(unit.body[2:])
    point('__name__ == "__main__"')
    main = unit.x('compare_chain', unit.name('__name__'), unit.literal('__main__'), labels=('Eq',))
    unit.body[2:] = [unit.stmt('if', (main,), body=body)]
    return unit, use, source, wrapper


class PythonRelationTests(unittest.TestCase):
    def relation(self, **options):
        unit = Unit('choice.py'); choices(unit, main=True)
        call = receivers(unit, **options); unit.body.append(unit.stmt('eval', (call,)))
        bindings, transformed = link(unit)
        return unit, call, bindings, transformed

    def test_independent_if_uses_successful_last_driver_without_exclusivity_claim(self):
        _unit, use, bindings, _ = self.relation()
        self.assertEqual(bindings.calls[use.id]['target'], 'dbapi.cursor.execute')
        self.assertEqual(set(bindings.dbapi_choices[next(c for c in bindings.dbapi_choices if c.endswith('#storage'))]),
                         {'sqlite3', 'psycopg2'})
        gaps = {row[3] for row in bindings.usage_gaps}
        self.assertTrue({'initialization_unproven', 'independent_conditions_not_exclusive', 'try_success_required'} <= gaps)

    def test_repeated_successful_cursor_constructions_have_same_conditional_identity(self):
        _unit, use, bindings, _ = self.relation()
        self.assertTrue(any('try_success_required' in text for text in bindings.calls[use.id]['conditions']))
        self.assertEqual(bindings.calls[use.id]['model']['rule'], 'native.sql')

    def test_unknown_driver_branch_cannot_be_approved_dbapi(self):
        unit = Unit('unknown_driver.py'); choices(unit, ('sqlite3', 'unreviewed_driver'))
        use = receivers(unit); unit.body.append(unit.stmt('eval', (use,)))
        bindings, _ = link(unit)
        self.assertNotIn(use.id, bindings.calls)
        self.assertTrue(any(row[3] == 'python_dbapi_driver_choice_not_closed' for row in bindings.usage_gaps))

    def test_unknown_object_overwrite_cannot_inherit_cursor_identity(self):
        _unit, use, bindings, _ = self.relation(mixed=True)
        self.assertNotIn(use.id, bindings.calls)
        self.assertTrue(any(row[3] == 'python_dbapi_receiver_reassignment_not_closed' for row in bindings.usage_gaps))

    def test_loop_control_is_not_silently_claimed_as_known_try_construction(self):
        _unit, use, bindings, _ = self.relation(loop=True)
        self.assertNotIn(use.id, bindings.calls)

    def test_star_import_can_overwrite_approved_configuration(self):
        unit = Unit('star.py'); choices(unit)
        unit.import_('*', 'ordinary_exports', '*')
        use = receivers(unit); unit.body.append(unit.stmt('eval', (use,)))
        self.assertNotIn(use.id, link(unit)[0].calls)

    def test_parameter_shadow_does_not_reuse_module_driver(self):
        unit = Unit('shadow.py'); choices(unit)
        use = unit.call(unit.member(unit.name('storage'), 'connect'), unit.literal('development'))
        unit.define('ordinary', ('storage',), (unit.stmt('return', (use,)),))
        self.assertNotIn(use.id, link(unit)[0].calls)

    def test_no_driver_definition_remains_unknown(self):
        unit = Unit('missing.py')
        use = receivers(unit); unit.body.append(unit.stmt('eval', (use,)))
        self.assertNotIn(use.id, link(unit)[0].calls)

    def test_connection_object_reassignment_blocks_cursor_role(self):
        unit = Unit('connection_override.py'); choices(unit)
        use = receivers(unit); unit.assign('connection', unit.obj())
        unit.body.append(unit.stmt('eval', (use,)))
        self.assertNotIn(use.id, link(unit)[0].calls)

    def test_try_failure_without_fallback_retains_initialization_gap(self):
        _unit, use, bindings, _ = self.relation(only_success=True)
        self.assertEqual(bindings.calls[use.id]['target'], 'dbapi.cursor.execute')
        self.assertTrue({'initialization_unproven', 'try_success_required'} <= {row[3] for row in bindings.usage_gaps})

    def test_unique_lambda_preserves_original_target_id(self):
        unit = Unit('wrapper.py'); wrapper = lambda_assignment(unit)
        use = unit.call(unit.name('preserve'), unit.literal('text')); unit.body.append(unit.stmt('eval', (use,)))
        bindings, transformed = link(unit)
        self.assertEqual(bindings.local_functions(use.args[0], bindings.functions[unit.module]), (wrapper.id,))
        actual = next(expression for function in transformed.functions for statement in function.body
                      for expression in statement.expressions if expression.id == use.id)
        self.assertEqual((actual.args[0].kind, actual.args[0].name), ('rule_local_callee', wrapper.id))

    def test_lambda_multiple_assignments_cannot_select_an_arbitrary_wrapper(self):
        unit = Unit('ambiguous_lambda.py'); lambda_assignment(unit); lambda_assignment(unit)
        use = unit.call(unit.name('preserve'), unit.literal('text')); unit.body.append(unit.stmt('eval', (use,)))
        bindings, _ = link(unit)
        self.assertEqual(bindings.local_functions(use.args[0], bindings.functions[unit.module]), ())

    def test_lambda_parameter_shadow_does_not_use_module_assignment(self):
        unit = Unit('lambda_shadow.py'); lambda_assignment(unit)
        use = unit.call(unit.name('preserve'), unit.literal('text'))
        fn = unit.define('ordinary', ('preserve',), (unit.stmt('return', (use,)),))
        bindings, _ = link(unit)
        self.assertEqual(bindings.local_functions(use.args[0], bindings.functions[fn.id]), ())

    def test_dynamic_function_factory_is_not_lambda_identity(self):
        unit = Unit('dynamic.py'); unit.assign('preserve', unit.call(unit.name('factory')))
        use = unit.call(unit.name('preserve'), unit.literal('text')); unit.body.append(unit.stmt('eval', (use,)))
        bindings, _ = link(unit)
        self.assertEqual(bindings.local_functions(use.args[0], bindings.functions[unit.module]), ())

    def run_pipeline(self, **options):
        unit, use, source, wrapper = pipeline(**options)
        bindings, transformed = link(unit); c = bindings.catalogue
        bind = dict(unit.source.prepared.binding)
        row = {'path': unit.path, 'bytes': len(unit.source.raw), 'sha256': unit.source.sha256, 'language': 'python'}
        job = SimpleNamespace(selected_rules=('native.sql',), task_id='e0014-python-author',
            workspace=bind['workspace_id'], project_id=bind['project_id'], snapshot_id=bind['snapshot_id'],
            composition_sha256='c'*64, rule_pack_sha256=c.rule_sha, model_pack_sha256=c.model_sha, files=(row,))
        facts = index(bindings, [{**row, 'state': 'complete', 'reasons': []}], job, [row])
        permit = SourcePermit(tuple(sorted(bind.items())), frozenset(((unit.path, unit.source.sha256, 'python'),)),
                              'e0014-original-private-ir/1')
        engine = RuleEngine(transformed, permit, bindings.budget, c, bindings)
        engine.run()
        rows, _suppressed, gaps = candidates(engine, c, publication_rules(facts, job.selected_rules),
            {unit.path: row}, {unit.path: unit.source.raw}, job)
        return bindings, engine, rows, gaps, use, source, wrapper, facts

    def test_main_guard_lambda_format_branch_reaches_sql_source_sink_and_candidate(self):
        bindings, engine, rows, _gaps, use, source, wrapper, facts = self.run_pipeline()
        self.assertEqual(bindings.calls[use.id]['target'], 'dbapi.cursor.execute')
        self.assertIn('native.sql', publication_rules(facts, ('native.sql',)))
        self.assertTrue(any(request.site == use.id for _model, request in engine.sinks.values()))
        token = next(token for token, row in bindings.sources.items() if row['origin'] == source.origin)
        self.assertTrue(any(request.site == use.id and token in request.arguments[0].sources
                            for _model, request in engine.sinks.values()))
        actual = [row for row in rows if row['source_token'] == token]
        self.assertTrue(actual)
        self.assertTrue(any(step['operation'] == 'rule_source' for row in actual
                            for path in row['evidence']['paths'] for step in path))
        self.assertTrue(all(row['classification'] == 'candidate_only' and not row['evidence']['security_confirmation']
                            for row in actual))
        self.assertTrue(any(key[0] == wrapper.id for key in engine.results))
        self.assertTrue({'initialization_unproven', 'try_success_required'} <= {row[3] for row in bindings.usage_gaps})

    def test_fixed_query_does_not_inherit_unused_format_argument_source(self):
        _bindings, engine, rows, _gaps, use, _source, _wrapper, _facts = self.run_pipeline(fixed=True)
        actual = [request for _model, request in engine.sinks.values() if request.site == use.id]
        self.assertTrue(actual)
        self.assertFalse(any(request.arguments[0].sources for request in actual))
        self.assertFalse(rows)

    def test_dynamic_lambda_body_is_not_claimed_as_precise_transparent_flow(self):
        _bindings, engine, rows, _gaps, use, _source, _wrapper, _facts = self.run_pipeline(dynamic=True)
        actual = [request for _model, request in engine.sinks.values() if request.site == use.id]
        self.assertTrue(actual)
        self.assertTrue(any(request.arguments[0].unknowns for request in actual))
        self.assertFalse(rows)
