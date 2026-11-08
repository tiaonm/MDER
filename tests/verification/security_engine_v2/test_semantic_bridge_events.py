"""BE037-042 retain stream identity and OS-vs-protocol separation."""
import copy
import unittest
from dataclasses import replace
import engine_protocol.semantic_revision1 as ep
from verification.semantic_protocol_v1.support import event,B,result_case


class EventBridgeTests(unittest.TestCase):
    def stream(self):return ep.SemanticEventStream(binding=B,stream_id='stream.benign')

    def test_be037_seq_is_attempt_and_stream_scoped(self):
        s=self.stream();s.feed(ep.encode_event(event()))
        other=event(2,'progress');other['binding']['attempt_id']='attempt.other'
        with self.assertRaises(ep.SemanticProtocolError):s.feed(ep.encode_event(other))
        s=self.stream();other=event();other['stream_id']='stream.other'
        with self.assertRaises(ep.SemanticProtocolError):s.feed(ep.encode_event(other))

    def test_be038_strict_stream_and_line_budget(self):
        for raw in (b'{}\r\n',b'\n',b'x'*65536):
            with self.subTest(raw_bytes=len(raw)):
                with self.assertRaises(ep.SemanticProtocolError):self.stream().feed(raw)
        s=self.stream();s.feed(ep.encode_event(event())[:-1])
        with self.assertRaises(ep.SemanticProtocolError):s.finish(actual_exit_code=0)
        other=event();other['unknown']=1
        with self.assertRaises(ep.SemanticProtocolError):ep.encode_event(other)

    def test_be039_one_terminal_no_post_terminal(self):
        s=self.stream();s.feed(ep.encode_event(event()));s.feed(ep.encode_event(event(2,'finished')))
        with self.assertRaises(ep.SemanticProtocolError):s.feed(ep.encode_event(event(3,'progress')))

    def test_be040_eof_does_not_prove_exit(self):
        s=self.stream();s.feed(ep.encode_event(event()));s.feed(ep.encode_event(event(2,'finished')))
        with self.assertRaises(ep.SemanticProtocolError):s.finish(actual_exit_code=None)
        r,cp,ctx=result_case();d=ep.finalization_decision(r,checkpoint=cp,context=replace(ctx,os_exit_observed=None))
        self.assertFalse(d.eligible);self.assertFalse(d.commit_authorized)

    def test_be041_cancel_nonce_and_latch(self):
        from .support_semantic_bridge import bootstrap,cancel_request,NOW
        f=bootstrap();latch=ep.SemanticCancellationLatch(binding=dict(f.inputs.material.job['binding']))
        request=cancel_request(f.inputs)
        latch.observe(request,now_utc=NOW);latch.observe(request,now_utc=NOW)
        self.assertTrue(latch.latched)
        self.assertEqual(latch._request.as_dict(),request.as_dict())
        with self.assertRaises(ep.SemanticProtocolError):
            latch.observe(cancel_request(f.inputs,nonce='nonce.changed'),now_utc=NOW)

    def test_be042_checkpoint_partition_no_submit(self):
        r,cp,ctx=result_case();d=ep.finalization_decision(r,checkpoint=cp,context=ctx)
        self.assertTrue(d.eligible)
        self.assertFalse(d.commit_authorized)
        from .support_semantic_bridge import projected,PRODUCER
        from security_engine.semantics.closeout import checkpoint
        *_,bundle=projected();pop=bundle.population
        latch=ep.SemanticCancellationLatch(binding=dict(pop.document['binding']))
        point=checkpoint(pop,producer=PRODUCER,latch=latch,stop_reason=None,last_event_seq=1,observations=())
        row=point.as_dict()
        present=[field for field in ('completed_refs','partial_refs','failed_refs','not_run_refs') if row[field]]
        self.assertTrue(present)
        original=present[0];other='failed_refs' if original!='failed_refs' else 'completed_refs'
        row[other]=[row[original][0]]
        with self.assertRaises(ep.SemanticProtocolError):
            ep.validate_checkpoint(row,population=pop,latch=latch,counters=())
