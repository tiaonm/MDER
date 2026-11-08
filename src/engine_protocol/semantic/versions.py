# B2版本及冻结算法／传输／OS预算常量；本次只解释用途，所有版本、摘要和阈值原值保留。
"""Explicit B2 component identity; B1 root identity is unchanged."""

COMPONENT_VERSION = "0.1.0-rc1"
PROTOCOL_VERSION = "1.1.0-rc1"
BASELINE_ID = "B2-D68/1"
CANONICAL_ID = "se-canonical-json/1"
SCHEMA_INDEX_SHA256 = "de027cb08b48f4762e3c39849de5596ee99efd815db8d7e1c46ed3937caa523f"
B1_PACKAGE_VERSION = "0.1.0-rc1"
B1_PROTOCOL_VERSION = "1.0.0-rc1"
B1_SCHEMA_INDEX_SHA256 = "9abb3c14de4101580f53eb106338a17251c769402e9f87c4c6725b7ebef9b157"
MAX_CONTROL_BYTES = 1_048_576
MAX_STREAM_BYTES = 8_388_608
MAX_LINE_BYTES = 65_536
MAX_PAGE_BYTES = 1_048_576
MAX_PAGE_RECORDS = 2_000
MAX_MEMBERS = 4_096
MAX_EVIDENCE_BYTES = 536_870_912
SCHEMA_IDS = ('se.engine_job_semantic/1', 'se.semantic_artifact_ref/1', 'se.semantic_budget_view/1', 'se.semantic_cancel_request/1', 'se.semantic_capability_release/1', 'se.semantic_cfg_block_record/1', 'se.semantic_checkpoint/1', 'se.semantic_control_edge_record/1', 'se.semantic_coverage/1', 'se.semantic_dependency_record/1', 'se.semantic_diagnostic_record/1', 'se.semantic_directory_index/1', 'se.semantic_directory_member/1', 'se.semantic_effect_record/1', 'se.semantic_expectation_source/1', 'se.semantic_factset_header/1', 'se.semantic_frontend_view/1', 'se.semantic_implementation_view/1', 'se.semantic_manifest/1', 'se.semantic_model_bundle/1', 'se.semantic_model_descriptor/1', 'se.semantic_model_effect/1', 'se.semantic_object_ref/1', 'se.semantic_operation_record/1', 'se.semantic_origin/1', 'se.semantic_plan/1', 'se.semantic_policy_view/1', 'se.semantic_population_revision/1', 'se.semantic_precision_loss_record/1', 'se.semantic_read_grant/1', 'se.semantic_record_ref/1', 'se.semantic_result_envelope/1', 'se.semantic_scope_seed/1', 'se.semantic_solve_group_record/1', 'se.semantic_summary_record/1', 'se.semantic_unit_record/1', 'se.semantic_value/1', 'se.semantic_witness_path_record/1', 'se.semantic_witness_query_record/1', 'se.semantic_worker_event/1')
FACT_KINDS = ('unit', 'operation', 'cfg_block', 'control_edge', 'dependency', 'summary', 'effect', 'diagnostic', 'witness_query', 'witness_path', 'precision_loss', 'solve_group')
RECORD_SCHEMAS = {'unit': 'se.semantic_unit_record/1', 'operation': 'se.semantic_operation_record/1', 'cfg_block': 'se.semantic_cfg_block_record/1', 'control_edge': 'se.semantic_control_edge_record/1', 'dependency': 'se.semantic_dependency_record/1', 'summary': 'se.semantic_summary_record/1', 'effect': 'se.semantic_effect_record/1', 'diagnostic': 'se.semantic_diagnostic_record/1', 'witness_query': 'se.semantic_witness_query_record/1', 'witness_path': 'se.semantic_witness_path_record/1', 'precision_loss': 'se.semantic_precision_loss_record/1', 'solve_group': 'se.semantic_solve_group_record/1'}
ALGORITHMCAPS = {'blocks_per_function': 4096, 'call_string': 2, 'call_targets_including_unknown': 128, 'constants': 8, 'contexts_including_overflow': 8, 'diagnostics': 10000, 'edges_shared': 1000000, 'explanation_depth': 5, 'field_depth': 3, 'fields': 32, 'file_bytes': 2097152, 'file_parse_and_lower_ms': 5000, 'files': 5000, 'functions': 10000, 'inventory_bytes': 104857600, 'nodes_shared': 500000, 'operations_per_function': 16384, 'parse_work_bytes': 104857600, 'pending': 100000, 'points_to': 16, 'poll_items': 1000, 'poll_ms': 100, 'recursive_started_rounds': 8, 'sources': 64, 'state_publications': 64, 'transfers': 1000000, 'traversal_depth': 256, 'wall_ms': 1200000, 'witness_paths': 8, 'witness_steps': 256}
TRANSPORTCAPS = {'control_stream_bytes': 8388608, 'evidence_bytes': 536870912, 'line_bytes_including_lf': 65536, 'members': 4096, 'page_bytes': 1048576, 'page_records': 2000, 'scratch_bytes': 134217728, 'stderr_bytes': 1048576}
OSCAPS = {'cpu_millis': 2000, 'memory_bytes': 1073741824, 'pids': 64}
