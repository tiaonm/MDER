"""D69 cancellation: eight authored methods; not executed during authoring."""

from .support import *


class CancellationTests(ContractTest):

    def test_b265_latch_not_cleared(self):
        latch=ep.SemanticCancellationLatch(binding=B);self.assertFalse(latch.latched)
        request=wire("se.semantic_cancel_request/1",binding=B,id="cancel.benign",nonce="nonce.benign",requested_at=NOW,reason="user_cancel")
        latch.observe(request,now_utc=NOW);self.assertTrue(latch.latched)
        bad=copy.deepcopy(request);bad["binding"]={**B,"attempt_id":"a.other"}
        self.rejects("B2_SCOPE_MISMATCH",lambda:latch.observe(bad,now_utc=NOW));self.assertTrue(latch.latched)

    def test_b266_attempt_nonce_time(self):
        request=wire("se.semantic_cancel_request/1",binding=B,id="cancel.benign",nonce="nonce.benign",requested_at=NOW,reason="user_cancel")
        latch=ep.SemanticCancellationLatch(binding=B);latch.observe(request,now_utc=NOW)
        changed=copy.deepcopy(request);changed["nonce"]="nonce.changed"
        self.rejects("B2_STATE_INVALID",lambda:latch.observe(changed,now_utc=NOW))
        future=copy.deepcopy(request);future["requested_at"]="2026-11-02T00:00:00.000Z"
        self.rejects("B2_STATE_INVALID",lambda:ep.SemanticCancellationLatch(binding=B).observe(future,now_utc=NOW))

    def test_b267_checkpoint_partition(self):
        c,pop,cp=checkpoint_case();latch=ep.SemanticCancellationLatch(binding=c["job"]["binding"])
        ep.validate_checkpoint(cp,population=pop,latch=latch,counters=())
        cp["not_run_refs"]=[local("operation.absent")]
        self.rejects("B2_STATE_INVALID",lambda:ep.validate_checkpoint(cp,population=pop,latch=latch,counters=()))

    def test_b268_late_cancel_result_not_stageable(self):
        result,cp,ctx=result_case();decision=ep.finalization_decision(result,checkpoint=cp,context=replace(ctx,current_cancel_latched=True))
        self.assertFalse(decision.eligible);self.assertIn("cancelled",decision.reason_codes);self.assertFalse(decision.commit_authorized)

    def test_b269_deadline_not_publication_limit(self):
        c,pop,cp=checkpoint_case();cp.update(deadline_observed=True,stop_reason="state_publication_limit")
        latch=ep.SemanticCancellationLatch(binding=c["job"]["binding"])
        self.rejects("B2_STATE_INVALID",lambda:ep.validate_checkpoint(cp,population=pop,latch=latch,counters=()))

    def test_b270_missing_os_exit_unknown(self):
        result,cp,ctx=result_case();decision=ep.finalization_decision(result,checkpoint=cp,context=replace(ctx,os_exit_observed=None))
        self.assertFalse(decision.eligible);self.assertIn("execution_unknown",decision.reason_codes)

    def test_b271_receipt_never_commit(self):
        result,cp,ctx=result_case();decision=ep.finalization_decision(result,checkpoint=cp,context=ctx)
        self.assertTrue(decision.eligible);self.assertFalse(decision.commit_authorized)
        self.assertEqual(len(decision.input_digests),3)

    def test_b272_restart_not_auto_submit(self):
        result,cp,ctx=result_case();before=literal(result)
        one=ep.finalization_decision(result,checkpoint=cp,context=ctx);two=ep.finalization_decision(result,checkpoint=cp,context=ctx)
        self.assertEqual(one,two);self.assertFalse(one.commit_authorized);self.assertEqual(literal(result),before)
        self.assertFalse(hasattr(two,"restart"))
