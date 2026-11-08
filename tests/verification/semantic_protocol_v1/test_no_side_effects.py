"""D69 no_side_effects: eight authored methods; not executed during authoring."""

from .support import *


class SideEffectTests(ContractTest):

    def test_b289_import_no_schema_reads(self):
        self.child("from pathlib import Path\ndef denied(*a,**k): raise AssertionError('schema read during import')\nPath.open=denied\nimport engine_protocol.semantic\n")

    def test_b290_import_no_target_fs(self):
        self.child("import builtins\nfrom pathlib import Path\ndef denied(*a,**k): raise AssertionError('target filesystem read')\nPath.read_bytes=denied\nPath.read_text=denied\nimport engine_protocol.semantic\n")

    def test_b291_import_no_process_network(self):
        self.child("import socket,subprocess,os\ndef denied(*a,**k): raise AssertionError('external operation')\nsocket.socket=denied\nsocket.create_connection=denied\nsubprocess.Popen=denied\nos.system=denied\nimport engine_protocol.semantic\n")

    def test_b292_no_provider_or_model_calls(self):
        self.child("import builtins\noriginal=builtins.__import__\ndef guarded(name,*a,**k):\n    if name.split('.')[0] in {'openai','anthropic','litellm','requests','httpx'}: raise AssertionError('provider imported')\n    return original(name,*a,**k)\nbuiltins.__import__=guarded\nimport engine_protocol.semantic\n")

    def test_b293_reader_not_path_resolver(self):
        from unittest.mock import patch
        directory,reader,ctx,raw=page_case();ep.schema_catalog()
        with patch("pathlib.Path.open",side_effect=AssertionError("must use explicit M reader")):
            rows=ep.verify_directory(directory,member_bytes=reader,context=ctx,grants=())
        self.assertEqual(len(rows),1)

    def test_b294_receipt_not_authorization(self):
        result,cp,ctx=result_case();decision=ep.finalization_decision(result,checkpoint=cp,context=replace(ctx,evidence_verified=False))
        self.assertFalse(decision.eligible);self.assertFalse(decision.commit_authorized)
        self.assertIn("evidence_unverified",decision.reason_codes)

    def test_b295_missing_dep_no_install(self):
        self.child("import builtins,subprocess\noriginal=builtins.__import__\ndef guarded(name,*a,**k):\n    if name.startswith('tree_sitter'): raise ImportError('native not installed')\n    return original(name,*a,**k)\nbuiltins.__import__=guarded\nsubprocess.Popen=lambda *a,**k: (_ for _ in ()).throw(AssertionError('installation attempted'))\nimport engine_protocol.semantic as ep\nassert ep.COMPONENT_VERSION=='0.1.0-rc1'\n")

    def test_b296_no_global_registration(self):
        self.child("import engine_protocol as b1\nbefore=b1.__all__\nimport engine_protocol.semantic as semantic\nassert b1.__all__==before\nassert 'SemanticRecord' not in b1.__all__\nassert b1.PROTOCOL_VERSION=='1.0.0-rc1'\n")
