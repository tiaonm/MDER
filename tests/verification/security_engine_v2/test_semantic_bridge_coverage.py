"""BE025-030: actual population, counters, limits and current admission."""
import unittest
from dataclasses import replace
import engine_protocol.semantic_revision1 as ep
from security_engine.semantics.closeout import initial_population,coverage
from security_engine.semantics.worker import run
from security_engine.semantics.boundary import admit
from security_engine.semantics.limits import Budget,Bounds,BudgetStop
from .support_semantic_bridge import bootstrap,snippets,PRODUCER,projected


class CoverageBridgeTests(unittest.TestCase):
    def test_be025_inventory_before_core_call(self):
        f=bootstrap();out=run(replace(f.inputs,expected_implementation_sha256='0'*64))
        self.assertIsNotNone(out.original_error)
        self.assertIsNotNone(out.population)
        self.assertEqual([u.source_path for u in out.population.units],['pure.py'])
        self.assertTrue(all(u.processing_state=='not_run' for u in out.population.units))
        self.assertIsNone(out.private_result)

    def test_be026_unknown_functions_not_zero(self):
        f=bootstrap();p=initial_population(f.inputs)
        c=coverage(p,factset_id=p.document['factset_id'],producer=PRODUCER,state='partial')
        d={r['kind']:r for r in c.as_dict()['dimensions']}
        self.assertEqual(d['files']['known_total'],1)
        self.assertIsNone(d['functions']['known_total'])
        self.assertTrue(d['functions']['unknown_sources'])

    def test_be027_state_partition_and_counters(self):
        *_,engine,projection,b=projected()
        for d in b.coverage.as_dict()['dimensions']:
            if d['known_total'] is not None:
                self.assertEqual(sum(d[s] for s in ('complete','partial','failed','not_run')),d['known_total'])
        from security_engine.semantics.closeout import counters
        actual={c['name']:c['used'] for c in counters(engine.budget)}
        self.assertEqual(actual['transfers'],engine.budget.transfer_count)
        self.assertEqual(actual['nodes_shared'],engine.budget.nodes)

    def test_be028_cumulative_deviation_required(self):
        f=bootstrap(approve_deviation=False)
        with self.assertRaises(ep.SemanticProtocolError):admit(f.inputs)
        self.assertEqual(admit(bootstrap().inputs).bounds.state_publications,64)

    def test_be029_shared_64_and_started_8(self):
        b=Budget(clock=lambda:0.0)
        for n in range(64):self.assertTrue(b.publication('f',n,n+1))
        with self.assertRaises(BudgetStop):b.publication('f',64,65)
        self.assertEqual(b.publications['f'],64)
        for _ in range(8):reservation=b.start_round(('g','h'));b.complete_round(reservation)
        with self.assertRaises(BudgetStop):b.start_round(('g','h'))
        self.assertEqual((b.started_rounds['g'],b.completed_rounds['h']),(8,8))

    def test_be030_depth5_explanation_only(self):
        b=Budget(clock=lambda:0.0)
        self.assertEqual(b.bounds.explanation_depth,5)
        # Solving has its own traversal allowance; explanation depth is not it.
        b.poll(depth=6)
        self.assertGreater(b.bounds.traversal_depth,b.bounds.explanation_depth)
        from security_engine.semantics.calls import target_set
        from security_engine.semantics.domain import Value
        targets,unknown=target_set(Value.unknown('unresolved'),128)
        self.assertTrue(unknown);self.assertLessEqual(len(targets)+int(unknown),128)
