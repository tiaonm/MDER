"""D69 events: eight authored methods; not executed during authoring."""

from .support import *


class EventTests(ContractTest):

    def test_b257_strict_lf_framing(self):
        stream=ep.SemanticEventStream(binding=B,stream_id="stream.benign");data=literal(event())+b"\n";out=[]
        for byte in data:out.extend(stream.feed(bytes([byte])))
        self.assertEqual(len(out),1);self.assertEqual(stream.last_seq,1)
        stream.feed(literal(event(2,"finished"))+b"\n");self.assertEqual(stream.finish(actual_exit_code=0),())

    def test_b258_duplicate_bom_truncated_multijson(self):
        raw=literal(event());bad=raw[:-1]+b',"seq":1}'+b"\n"
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.SemanticEventStream(binding=B,stream_id="stream.benign").feed(bad))
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.SemanticEventStream(binding=B,stream_id="stream.benign").feed(b"\xef\xbb\xbf"+raw+b"\n"))
        stream=ep.SemanticEventStream(binding=B,stream_id="stream.benign");stream.feed(raw)
        self.rejects("B2_SCHEMA_INVALID",lambda:stream.finish(actual_exit_code=0))
        self.rejects("B2_SCHEMA_INVALID",lambda:ep.SemanticEventStream(binding=B,stream_id="stream.benign").feed(raw+raw+b"\n"))

    def test_b259_attempt_stream_seq_independent(self):
        one=ep.SemanticEventStream(binding=B,stream_id="stream.benign");two=ep.SemanticEventStream(binding={**B,"attempt_id":"a.second"},stream_id="stream.benign")
        one.feed(literal(event())+b"\n");two.feed(literal(event(binding={**B,"attempt_id":"a.second"}))+b"\n")
        self.assertEqual((one.last_seq,two.last_seq),(1,1))
        self.rejects("B2_SCOPE_MISMATCH",lambda:one.feed(literal(event(2,"finished",binding={**B,"attempt_id":"a.second"}))+b"\n"))

    def test_b260_out_of_order_postterminal(self):
        stream=ep.SemanticEventStream(binding=B,stream_id="stream.benign");stream.feed(literal(event())+b"\n")
        self.rejects("B2_STATE_INVALID",lambda:stream.feed(literal(event(3,"finished"))+b"\n"))
        stream=ep.SemanticEventStream(binding=B,stream_id="stream.benign");stream.feed(literal(event())+b"\n"+literal(event(2,"finished"))+b"\n")
        self.rejects("B2_STATE_INVALID",lambda:stream.feed(literal(event(3,"progress"))+b"\n"))

    def test_b261_artifact_not_commit(self):
        stream=ep.SemanticEventStream(binding=B,stream_id="stream.benign");stream.feed(literal(event())+b"\n")
        rows=stream.feed(literal(event(2,"artifact"))+b"\n")
        self.assertEqual(rows[0]["kind"],"artifact");self.assertIsNone(stream.terminal)
        self.assertFalse(hasattr(stream,"commit_authorized"))

    def test_b262_cancel_no_success_terminal(self):
        stream=ep.SemanticEventStream(binding=B,stream_id="stream.benign");stream.feed(literal(event())+b"\n")
        terminal=event(2,"finished");terminal["body"]["stop_reason"]="cancelled"
        self.rejects("B2_STATE_INVALID",lambda:stream.feed(literal(terminal)+b"\n"))

    def test_b263_failure_reason_not_counter_alias(self):
        stream=ep.SemanticEventStream(binding=B,stream_id="stream.benign");stream.feed(literal(event())+b"\n")
        terminal=event(2,"finished");terminal["body"].update(processing_state="partial",stop_reason="job_deadline")
        row=stream.feed(literal(terminal)+b"\n")[0]
        self.assertEqual(row["body"]["stop_reason"],"job_deadline")
        self.assertNotEqual(row["body"]["stop_reason"],"state_publication_limit")

    def test_b264_eof_distinct_real_exit(self):
        stream=ep.SemanticEventStream(binding=B,stream_id="stream.benign");stream.feed(literal(event())+b"\n"+literal(event(2,"finished"))+b"\n")
        self.rejects("B2_EXECUTION_UNKNOWN",lambda:stream.finish(actual_exit_code=None))
        stream=ep.SemanticEventStream(binding=B,stream_id="stream.benign");stream.feed(literal(event())+b"\n"+literal(event(2,"finished"))+b"\n")
        self.rejects("B2_STATE_INVALID",lambda:stream.finish(actual_exit_code=7))
