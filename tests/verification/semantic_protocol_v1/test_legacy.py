# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""D69 legacy: eight authored methods; not executed during authoring."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

from .support import *


class LegacyTests(ContractTest):

    def test_b273_b1_files_exports_unchanged(self):
        self.assertEqual(b1.__version__,"0.1.0-rc1");self.assertNotIn("SemanticEventStream",b1.__all__)
        self.assertEqual(len(b1.__all__),111)
        self.assertNotIn("se.engine_job_semantic/1",b1.schema_catalog())

    def test_b274_b1_rejects_analyze(self):
        data=json.loads((working_path(ROOT, 'verification/engine_protocol_v2/fixtures/index-input.json')).read_bytes());job=data["job"]
        b1.validate(job["schema"],job)
        changed=copy.deepcopy(job);changed["task_kind"]="analyze"
        with self.assertRaises(b1.ProtocolError):b1.validate(job["schema"],changed)

    def test_b275_no_old_protocol_rewrite(self):
        ref=content();data=b"value = 1\n";original=literal(ref);grants,ctx=grant_context([ref])
        ep.validate_legacy_ref(ref,data=data,grants=grants,context=ctx)
        self.assertEqual(literal(ref),original);self.assertEqual(ref["object"]["protocol_version"],"1.0.0-rc1")

    def test_b276_b1_positive_bytes_valid(self):
        vectors=json.loads((working_path(ROOT, 'verification/engine_protocol_v2/fixtures/canonical-vectors.json')).read_bytes())
        for case in vectors["positive"]:
            expected=bytes.fromhex(case["expected_hex"])
            self.assertEqual(b1.canonical_bytes(case["value"]),expected)
            self.assertEqual(b1.loads_canonical(expected),case["value"])

    def test_b277_foreign_e1_factset_grant(self):
        material,grants,ctx=legacy_case();receipt=ep.validate_legacy_factset(material,grants=grants,context=ctx)
        self.assertEqual(receipt.header["id"],"facts.fixture")
        self.assertGreater(len(receipt.records),0)
        ctx=replace(ctx,committed_artifact_digests=frozenset())
        self.rejects("B2_ARTIFACT_UNCOMMITTED",lambda:ep.validate_legacy_factset(material,grants=grants,context=ctx))

    def test_b278_legacy_span_pair_exact(self):
        raw=b"\xef\xbb\xbfvalue = 1\r\n";o=origin(raw,start=3,end=8);entry,_=source_entry(raw)
        grants,ctx=grant_context([entry.content_ref,{"family":"b1_object","object":entry.inventory_entry_ref["source_inventory_ref"]}])
        record=ep.validate_origin(o,source_entries=(entry,),source_bytes={entry.path:raw},local_records=(),external_records=(),context=ctx,grants=grants)
        self.assertEqual(record.as_dict(),o);self.assertEqual(o["value"]["span"]["protocol_version"],"1.0.0-rc1")

    def test_b279_no_index_shell_semantic_job(self):
        data=json.loads((working_path(ROOT, 'verification/engine_protocol_v2/fixtures/index-input.json')).read_bytes());job=data["job"]
        job["analysis_stage"]="semantic"
        with self.assertRaises(b1.ProtocolError):b1.validate(job["schema"],job)
        self.assertIsNone(job["plan_ref"])

    def test_b280_adapter_exact_schema_pair(self):
        ref=content();ref["object"]["protocol_version"]="1.1.0-rc1";grants,ctx=grant_context([])
        self.rejects("B2_VERSION_UNSUPPORTED",lambda:ep.validate_legacy_ref(ref,data=b"value = 1\n",grants=grants,context=ctx))
        self.assertEqual(ep.PROTOCOL_VERSION,"1.1.0-rc1");self.assertEqual(b1.PROTOCOL_VERSION,"1.0.0-rc1")
