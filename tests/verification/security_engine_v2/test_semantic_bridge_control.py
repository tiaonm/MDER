"""BE031-036 inject at actual revised-core catches, not generic poll stand-ins."""
import unittest
from .support_semantic_bridge_continuation import stopped_at
from .support_semantic_bridge import bootstrap,hand_program
from security_engine.semantics.limits import Budget
from security_engine.semantics.summaries_e2b_v1 import analyze
from security_engine.semantics.closeout import initial_population


class ControlBridgeTests(unittest.TestCase):
    def check_site(self,site,reason):
        f,b,e,r=stopped_at(site,reason)
        self.assertTrue(b.fired)
        self.assertEqual(e.stop_reason,reason)
        self.assertEqual(e.original_stop.reason,reason)
        self.assertEqual(b.observations[0][1],'process' if site=='publication' else 'run')
        self.assertEqual(b.after_semantic,[])
        self.assertNotIn('state_publication_limit',b.sealed.values())
        self.assertEqual(r.processing_state,'partial')
        return b,e,r

    def test_be031_publication_cancel_preserved(self):self.check_site('publication','cancelled')
    def test_be032_publication_deadline_preserved(self):self.check_site('publication','job_deadline')
    def test_be033_round_entry_cancel_preserved(self):self.check_site('round','cancelled')
    def test_be034_round_entry_deadline_preserved(self):self.check_site('round','job_deadline')

    def test_be035_early_constructor_or_context_stop(self):
        f=bootstrap();p=initial_population(f.inputs)
        a,program,permit=hand_program(f)
        b=Budget(clock=lambda:0.0,cancelled=lambda:True)
        result=analyze(program,permit,budget=b,registry=a.registry)
        self.assertEqual(result.processing_state,'partial')
        self.assertTrue(p.units)
        self.assertEqual(b.transfer_count,0)

    def test_be036_no_semantic_work_after_latch(self):
        b,e,r=self.check_site('publication','cancelled')
        before=(b.transfer_count,dict(b.publications),dict(b.started_rounds))
        again=e.finish(set())
        self.assertEqual(again.processing_state,'partial')
        self.assertEqual(before,(b.transfer_count,dict(b.publications),dict(b.started_rounds)))
        self.assertEqual(b.after_semantic,[])
