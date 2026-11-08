"""Document/snapshot consistency only; never executes an AV or issues a credential.

Run from anywhere: python <framework>/校验工具/validate_framework.py
Use --require-live-code --workspace <workspace> for strict source hash checks.
An offline document archive intentionally omits external runtime source files.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path, PurePosixPath, PureWindowsPath
import re
import sys
from urllib.parse import unquote, urlsplit


EXPECTED_COUNTS = {
    'core_objects': 15, 'core_fields': 251, 'formal_objects': 47,
    'state_dimensions': 7, 'state_transitions': 106, 'guard_definitions': 40,
    'combination_predicates': 15, 'architecture_verifications': 25,
    'architecture_criteria': 126, 'hard_prerequisite_edges': 48,
    'invariants': 37, 'security_domains': 40, 'technical_classes': 24,
}
EXPECTED_SOURCES = {
    'core_dictionary', 'write_permissions', 'state_contract', 'av_catalog',
    'historical_schedule', 'rolling_policy', 'invariants_v12', 'invariants_addendum',
    'scope_mapping', 'security_catalog', 'observed_av01_local', 'observed_native_pg',
    'observed_python', 'observed_optimization', 'flow_counterexamples',
    'implementation_tiers', 'deferred_decisions',
}
IMPLEMENTATION_STATUSES = {'已实现', '受控候选', '接口骨架', '待实现'}
MODULE_IDS = {f'MOD{i:02}' for i in range(1, 23)}
FORBIDDEN_SOURCE_PARTS = {'local-data', 'private', '.git', 'node_modules', '__pycache__'}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def unique_object_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('duplicate JSON key: ' + key)
        result[key] = value
    return result


def read_json(path: Path):
    return json.loads(path.read_text(encoding='utf-8-sig'), object_pairs_hook=unique_object_pairs)


def relative_key(value) -> Path:
    if not isinstance(value, str) or not value or '\x00' in value:
        raise ValueError('nonempty relative path required')
    windows = PureWindowsPath(value)
    posix = PurePosixPath(value.replace('\\', '/'))
    if windows.drive or windows.root or posix.is_absolute() or '..' in posix.parts:
        raise ValueError('path must stay within its declared root: ' + value)
    if any(':' in part for part in posix.parts):
        raise ValueError('path has a stream/scheme component: ' + value)
    return Path(*posix.parts)


def under(root: Path, value) -> Path:
    resolved = (root / relative_key(value)).resolve()
    if not resolved.is_relative_to(root):
        raise ValueError('resolved path escapes root: ' + str(value))
    return resolved


def aware_timestamp(value) -> bool:
    if not isinstance(value, str):
        return False
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        return parsed.tzinfo is not None and parsed.utcoffset() is not None
    except ValueError:
        return False


def duplicates(values) -> bool:
    return len(values) != len(set(values))


def metric_ids(catalog):
    result = []
    for verification in catalog['verifications']:
        counts = {}
        metrics = [criterion['metric'] for criterion in verification['pass_fail_criteria']]
        for metric in metrics:
            counts[metric] = counts.get(metric, 0) + 1
        seen = {}
        for metric in metrics:
            seen[metric] = seen.get(metric, 0) + 1
            suffix = ':' + str(seen[metric]) if counts[metric] > 1 else ''
            result.append(verification['verification_ref'] + ':' + metric + suffix)
    return result


def markdown_anchors(text):
    anchors = set(re.findall(r'<a\s+(?:name|id)=["\']([^"\']+)["\']', text, re.I))
    occurrences = {}
    for heading in re.findall(r'^#{1,6}\s+(.+?)\s*#*$', text, re.M):
        heading = re.sub(r'<[^>]*>', '', heading)
        heading = re.sub(r'[^\w\-\s]', '', heading.lower()).strip().replace(' ', '-')
        occurrence = occurrences.get(heading, 0)
        occurrences[heading] = occurrence + 1
        anchors.add(heading + ('-' + str(occurrence) if occurrence else ''))
    return anchors


def markdown_links(document: Path, framework_root: Path):
    text = document.read_text(encoding='utf-8-sig')
    # Code examples are quoted data, not navigation links.
    text = re.sub(r'^```.*?^```\s*$', '', text, flags=re.S | re.M)
    checked = []
    failures = []
    for match in re.finditer(r'!?\[[^\]\n]*\]\((?:<([^>]+)>|([^\)\n]+))\)', text):
        target = (match.group(1) or match.group(2)).strip()
        # A Markdown title after the URL is not part of the path.
        target = re.sub(r'\s+["\'].*["\']$', '', target)
        parsed = urlsplit(target)
        if parsed.scheme or parsed.netloc:
            continue
        path = unquote(parsed.path)
        resolved = (document.parent / path).resolve() if path else document
        if not resolved.is_relative_to(framework_root) or not resolved.is_file():
            failures.append(f'LOCAL_LINK_MISSING_OR_OUTSIDE_PACKAGE:{document.name}:{target}')
            continue
        if parsed.fragment and resolved.suffix.lower() == '.md':
            fragment = unquote(parsed.fragment)
            if fragment not in markdown_anchors(resolved.read_text(encoding='utf-8-sig')):
                failures.append(f'LOCAL_ANCHOR_MISSING:{document.name}:{target}')
                continue
        checked.append(target)
    return checked, failures


def validate(framework_root: Path, workspace: Path, require_live_code: bool = False):
    errors = []
    warnings = []
    live_checked = []
    unavailable = []
    source_drift = []
    checked_links = []
    counts = {}
    traceability_counts = {}
    modules = []

    def check(condition, message):
        if not condition:
            errors.append(message)

    try:
        framework_root = framework_root.resolve(strict=True)
        workspace = workspace.resolve(strict=True)
        index = read_json(framework_root / '模块与代码索引.json')
        check(index['schema_version'] == 'framework-module-code-index/v1', 'INDEX_SCHEMA_VERSION_INVALID')
        check(index['design_version'] == '1.3', 'INDEX_DESIGN_VERSION_INVALID')
        check(aware_timestamp(index['generated_at']), 'INDEX_GENERATED_AT_INVALID')
        snapshots = index['source_snapshots']
        ids = [item['source_id'] for item in snapshots]
        copies = [item['copied_path'] for item in snapshots]
        check(not duplicates(ids), 'DUPLICATE_SNAPSHOT_ID')
        check(not duplicates(copies), 'DUPLICATE_SNAPSHOT_COPY_PATH')
        check(set(ids) == EXPECTED_SOURCES, 'SOURCE_SNAPSHOT_SET_CHANGED')
        documents = {}
        for item in snapshots:
            copied = under(framework_root, item['copied_path'])
            check(copied.is_file(), 'SNAPSHOT_MISSING:' + item['copied_path'])
            if not copied.is_file():
                continue
            check(re.fullmatch(r'[0-9a-f]{64}', item['sha256']) is not None,
                  'INVALID_SNAPSHOT_SHA256:' + item['source_id'])
            check(digest(copied) == item['sha256'], 'SNAPSHOT_SHA256_MISMATCH:' + item['source_id'])
            check(copied.stat().st_size == item['bytes'], 'SNAPSHOT_SIZE_MISMATCH:' + item['source_id'])
            check(aware_timestamp(item['captured_at']), 'SNAPSHOT_CAPTURE_TIME_INVALID:' + item['source_id'])
            documents[item['source_id']] = read_json(copied) if copied.suffix == '.json' else copied.read_text(encoding='utf-8-sig')
            # Original workspace sources are provenance metadata, not an offline
            # archive dependency. A later report/source change is reported drift.
            original = under(workspace, item['source_path'])
            if original.is_file() and digest(original) != item['sha256']:
                source_drift.append(item['source_path'])

        core = documents['core_dictionary']
        policy = documents['write_permissions']
        state = documents['state_contract']
        catalog = documents['av_catalog']
        rolling = documents['rolling_policy']
        baseline_inv = documents['invariants_v12']['invariants']
        added_inv = documents['invariants_addendum']['invariants']
        original_cases = documents['flow_counterexamples']['cases']
        added_cases = documents['invariants_addendum']['counterexamples']
        mapping = documents['scope_mapping']
        av_refs = [row['verification_ref'] for row in catalog['verifications']]
        invariant_refs = [row['id'] for row in baseline_inv] + [row['invariant_id'] for row in added_inv]
        counts = dict(
            core_objects=len(core['objects']),
            core_fields=sum(len(row['fields']) for row in core['objects']),
            formal_objects=len(policy['objects']),
            state_dimensions=len(state['dimensions']),
            state_transitions=len(state['transitions']),
            guard_definitions=len(state['guard_definitions']),
            combination_predicates=len(state['combination_predicates']),
            architecture_verifications=len(catalog['verifications']),
            architecture_criteria=sum(len(row['pass_fail_criteria']) for row in catalog['verifications']),
            hard_prerequisite_edges=sum(len(row['prerequisite_verification_refs']) for row in catalog['verifications']),
            invariants=len(invariant_refs), security_domains=len(mapping['domain_to_classes']),
            technical_classes=len(mapping['classifications']),
        )
        check(counts == EXPECTED_COUNTS, 'FROZEN_BASELINE_COUNTS_CHANGED:' + json.dumps(counts, ensure_ascii=False))
        check(index['baseline_counts'] == counts, 'INDEX_BASELINE_COUNTS_MISMATCH')
        check(set(av_refs) == {f'AV{i:02}' for i in range(1, 26)} and not duplicates(av_refs), 'AV_IDS_INVALID_OR_DUPLICATED')
        check(set(invariant_refs) == {f'INV{i:02}' for i in range(1, 38)} and not duplicates(invariant_refs), 'INV_IDS_INVALID_OR_DUPLICATED')
        check({row['id'] for row in baseline_inv} == {f'INV{i:02}' for i in range(1, 32)}, 'BASELINE_INV01_31_CHANGED')
        check({row['invariant_id'] for row in added_inv} == {f'INV{i:02}' for i in range(32, 38)}, 'ADDITIVE_INV32_37_CHANGED')
        case_ids = [row['case_id'] for row in original_cases + added_cases]
        check(set(case_ids) == {f'CE{i:02}' for i in range(1, 19)} and not duplicates(case_ids),
              'COUNTEREXAMPLE_IDS_MISSING_OR_DUPLICATED')
        check({row['case_id'] for row in original_cases} == {f'CE{i:02}' for i in range(1, 13)},
              'ORIGINAL_CE01_12_CHANGED')
        check({row['case_id'] for row in added_cases} == {f'CE{i:02}' for i in range(13, 19)},
              'ADDITIVE_CE13_18_CHANGED')
        referenced_cases = set()
        inv_case_refs = {}
        for row in baseline_inv:
            refs = row['case_refs']
            check(bool(refs) and set(refs) <= set(case_ids) and not duplicates(refs),
                  'INVARIANT_CE_REF_DANGLING_OR_EMPTY:' + row['id'])
            check(set(row['consequence_refs']) <= set(case_ids), 'INVARIANT_CONSEQUENCE_CE_REF_DANGLING:' + row['id'])
            referenced_cases.update(refs)
            inv_case_refs[row['id']] = set(refs)
        for row in added_inv:
            refs = row['cases']
            check(bool(refs) and set(refs) <= set(case_ids) and not duplicates(refs),
                  'ADDITIVE_INVARIANT_CE_REF_DANGLING_OR_EMPTY:' + row['invariant_id'])
            check(row['consequence_ref'] in case_ids, 'ADDITIVE_INVARIANT_CONSEQUENCE_CE_DANGLING:' + row['invariant_id'])
            referenced_cases.update(refs)
            inv_case_refs[row['invariant_id']] = set(refs)
        check(referenced_cases == set(case_ids), 'COUNTEREXAMPLE_WITHOUT_INVARIANT_REFERENCE')
        for row in added_cases:
            check(bool(row['invariant_ids']) and set(row['invariant_ids']) <= set(invariant_refs),
                  'ADDITIVE_COUNTEREXAMPLE_INV_REF_DANGLING:' + row['case_id'])
            check(all(row['case_id'] in inv_case_refs[ref] for ref in row['invariant_ids']),
                  'ADDITIVE_COUNTEREXAMPLE_BIDIRECTIONAL_REF_MISMATCH:' + row['case_id'])
        matrix_refs = {value.upper() for value in re.findall(r'\bCE\d{2}\b', documents['implementation_tiers'], re.I)}
        check(matrix_refs <= set(case_ids), 'IMPLEMENTATION_TIER_CE_REF_DANGLING')
        tier_domains = re.findall(r'^###\s+2\.(\d+)\s', documents['implementation_tiers'], re.M)
        check(set(tier_domains) == {str(i) for i in range(1, 14)} and not duplicates(tier_domains),
              'IMPLEMENTATION_TIER_DOMAIN_SET_CHANGED')
        decisions = documents['deferred_decisions']['entries']
        decision_ids = [row['id'] for row in decisions]
        check(set(decision_ids) == {f'D{i:02}' for i in range(1, 14)} and not duplicates(decision_ids),
              'DEFERRED_DECISION_IDS_CHANGED')
        for row in decisions:
            check(bool(row['defer_until']['event_gates']) and bool(row['triggered_restrictions']),
                  'DEFERRED_DECISION_WITHOUT_TRIGGER_OR_RESTRICTION:' + row['id'])
        traceability_counts = dict(original_counterexamples=len(original_cases),
            additional_counterexamples=len(added_cases), total_counterexamples=len(case_ids),
            implementation_tier_domains=len(tier_domains), deferred_decisions=len(decisions))
        check(index['traceability_counts'] == traceability_counts, 'INDEX_TRACEABILITY_COUNTS_MISMATCH')
        check(not duplicates([row['object_name'] for row in core['objects']]), 'DUPLICATE_CORE_OBJECT')
        check(not duplicates([row['object'] for row in policy['objects']]), 'DUPLICATE_FORMAL_OBJECT')
        for row in core['objects']:
            check(not duplicates([field['name'] for field in row['fields']]), 'DUPLICATE_CORE_FIELD:' + row['object_name'])
            check(set(row['invariant_refs']) <= set(invariant_refs), 'CORE_INVARIANT_REF_DANGLING:' + row['object_name'])
            check(set(row['verification_refs']) <= set(av_refs), 'CORE_AV_REF_DANGLING:' + row['object_name'])
        for row in policy['objects']:
            refs = re.findall(r'INV\d{2}', row['invariants'])
            check(set(refs) <= set(invariant_refs), 'WRITE_POLICY_INVARIANT_REF_DANGLING:' + row['object'])
            check(set(row['verification_refs']) <= set(av_refs), 'WRITE_POLICY_AV_REF_DANGLING:' + row['object'])
        for category in ('transitions', 'guard_definitions', 'combination_predicates'):
            check(not duplicates([row['id'] for row in state[category]]), 'DUPLICATE_STATE_INDEX:' + category)
        known_guards = {row['id'] for row in state['guard_definitions']}
        for row in state['transitions']:
            check(set(row['guard_ids']) <= known_guards, 'DANGLING_GUARD_REF:' + row['id'])
            check(row['dimension'] in state['dimensions'], 'DANGLING_STATE_DIMENSION:' + row['id'])
        check(len(re.findall(r'^\|\s*D\d{2}(?:\s+[^|]+)?\s*\|', documents['security_catalog'], re.M)) == 40,
              'SECURITY_CATALOG_DOMAIN_ROW_COUNT_CHANGED')
        check(not duplicates([row['domain_id'] for row in mapping['domain_to_classes']]), 'DUPLICATE_SECURITY_DOMAIN_ID')
        classes = {row['id'] for row in mapping['classifications']}
        for row in mapping['domain_to_classes']:
            check(set(row['technical_class_ids']) <= classes, 'DANGLING_TECHNICAL_CLASS_REF:' + row['domain_id'])
        for row in baseline_inv + added_inv:
            check(set(row['verification_refs']) <= set(av_refs), 'DANGLING_INVARIANT_AV_REF')
        for row in catalog['verifications']:
            check(set(row['invariant_ids']) <= set(invariant_refs), 'DANGLING_AV_INVARIANT_REF:' + row['verification_ref'])
            check(set(row['prerequisite_verification_refs']) <= set(av_refs), 'DANGLING_AV_PREREQUISITE:' + row['verification_ref'])
            check(set(row['ce_refs']) <= set(case_ids), 'DANGLING_AV_CE_REF:' + row['verification_ref'])
            check(row['status'] == 'not_executed' and row['actual'] is None, 'ORIGINAL_AV_RUNTIME_STATUS_CHANGED:' + row['verification_ref'])
        check(catalog['status'] == 'not_executed' and catalog['actual'] is None, 'ORIGINAL_CATALOG_RUNTIME_STATUS_CHANGED')
        check(rolling['verification_count'] == 25 and rolling['criteria_count'] == 126
              and len(rolling['hard_prerequisite_edges']) == 48, 'ROLLING_POLICY_BASELINE_COUNTS_CHANGED')
        baseline_edges = {(parent, row['verification_ref']) for row in catalog['verifications']
                          for parent in row['prerequisite_verification_refs']}
        rolling_edges = [tuple(edge) for edge in rolling['hard_prerequisite_edges']]
        check(set(rolling_edges) == baseline_edges and not duplicates(rolling_edges),
              'ROLLING_HARD_PREREQUISITE_GRAPH_CHANGED')
        criteria = metric_ids(catalog)
        registry = [row['criterion_id'] for row in rolling['criteria_registry']]
        check(set(registry) == set(criteria) and not duplicates(registry), 'ROLLING_CRITERIA_REGISTRY_CHANGED')
        original_criteria = [criterion for verification in catalog['verifications']
                             for criterion in verification['pass_fail_criteria']]
        criterion_by_id = dict(zip(criteria, original_criteria))
        for row in rolling['criteria_registry']:
            criterion = criterion_by_id[row['criterion_id']]
            expected_hash = hashlib.sha256(json.dumps(criterion, ensure_ascii=False,
                sort_keys=True, separators=(',', ':')).encode()).hexdigest()
            check(row['criterion'] == criterion and row['criterion_sha256'] == expected_hash,
                  'ROLLING_CRITERION_CONTENT_CHANGED:' + row['criterion_id'])
        gates = {row['verification_ref']: row for row in rolling['full_verification_gates']}
        check(len(gates) == len(rolling['full_verification_gates']) == 25, 'DUPLICATE_OR_MISSING_FULL_AV_GATE')
        for row in catalog['verifications']:
            ref = row['verification_ref']
            gate = gates[ref]
            check(set(gate['criterion_refs']) == {x for x in criteria if x.startswith(ref + ':')}, 'FULL_GATE_CRITERIA_CHANGED:' + ref)
            check(gate['prerequisite_verification_refs'] == row['prerequisite_verification_refs'], 'FULL_GATE_PREREQUISITES_CHANGED:' + ref)
            check(gate['pass_requires_all_original_criteria_and_gates'] is True, 'FULL_GATE_WEAKENED:' + ref)
            check(gate['status'] == 'not_executed' and gate['actual'] is None, 'ROLLING_FULL_AV_STATUS_CHANGED:' + ref)
        original = index['original_AV_status']
        check(original['catalog_status'] == catalog['status'], 'INDEX_ORIGINAL_CATALOG_STATUS_MISMATCH')
        check(original['verification_statuses'] == {row['verification_ref']: row['status'] for row in catalog['verifications']}, 'INDEX_ORIGINAL_AV_STATUSES_MISMATCH')
        check(original['actual_result_count'] == 0 and original['runtime_AVs_executed'] == 0
              and original['AVR_issued_count'] == 0 and original['CAT_issued_count'] == 0,
              'INDEX_MUST_NOT_CLAIM_RUNTIME_AV_OR_CREDENTIALS')
        local = documents['observed_av01_local']
        check(original['local_AV01_candidate_passed'] == local['passed'], 'LOCAL_AV01_CANDIDATE_STATUS_MISMATCH')
        check(original['local_AV01_original_status'] == local['original_AV01_status'], 'LOCAL_AV01_ORIGINAL_STATUS_MISMATCH')
        observed_ids = [row['source_id'] for row in index['observed_report_summaries']]
        check(set(observed_ids) == {ref for ref in EXPECTED_SOURCES if ref.startswith('observed_')}
              and not duplicates(observed_ids), 'OBSERVED_REPORT_SUMMARY_SET_INVALID')
        for observed in index['observed_report_summaries']:
            report = documents[observed['source_id']]
            check(all(report.get(k) == v for k, v in observed['summary'].items()), 'OBSERVED_REPORT_SUMMARY_MISMATCH:' + observed['source_id'])
            check('passed' in observed['summary'], 'OBSERVED_REPORT_CANNOT_OMIT_PASS_FAIL:' + observed['source_id'])
            check(report['runtime_AVs_executed'] == 0 and report['attestations_issued'] == 0,
                  'OBSERVED_REPORT_RUNTIME_AV_OR_ISSUANCE_CHANGED:' + observed['source_id'])
        modules = index['modules']
        module_ids = [row['module_id'] for row in modules]
        check(set(module_ids) == MODULE_IDS and not duplicates(module_ids), 'MODULE_IDS_MISSING_OR_DUPLICATED')
        check(set(index['impl_status_vocabulary']) == IMPLEMENTATION_STATUSES, 'IMPLEMENTATION_STATUS_VOCABULARY_CHANGED')
        seen_code_paths = {}
        referenced_invariants = set()
        for module in modules:
            mid = module['module_id']
            check(module['impl_status'] in IMPLEMENTATION_STATUSES, 'INVALID_IMPLEMENTATION_STATUS:' + mid)
            check(all(isinstance(module[field], str) and module[field].strip() for field in
                      ('name', 'owner_code', 'responsibility', 'verification_status')), 'MODULE_REQUIRED_FIELD_EMPTY:' + mid)
            check(set(module['AV_refs']) <= set(av_refs) and not duplicates(module['AV_refs']), 'MODULE_AV_REFS_INVALID:' + mid)
            check(set(module['INV_refs']) <= set(invariant_refs) and not duplicates(module['INV_refs']), 'MODULE_INV_REFS_INVALID:' + mid)
            referenced_invariants.update(module['INV_refs'])
            check(set(module['verification_evidence_refs']) <= {ref for ref in EXPECTED_SOURCES if ref.startswith('observed_')}, 'MODULE_REPORT_REF_DANGLING:' + mid)
            code_paths = [ref['path'] for ref in module['code_refs']]
            check(not duplicates(code_paths), 'DUPLICATE_CODE_REF_WITHIN_MODULE:' + mid)
            if module['impl_status'] in {'已实现', '受控候选'}:
                check(bool(code_paths), 'IMPLEMENTED_MODULE_WITHOUT_CODE_REFS:' + mid)
            for ref in module['code_refs']:
                check(ref['origin_available'] is True and aware_timestamp(ref['captured_at']), 'CODE_CAPTURE_METADATA_INVALID:' + mid)
                check(re.fullmatch(r'[0-9a-f]{64}', ref['sha256']) is not None, 'CODE_SHA256_INVALID:' + ref['path'])
                key = relative_key(ref['path'])
                check(not (set(key.parts) & FORBIDDEN_SOURCE_PARTS), 'PRIVATE_OR_RUNTIME_DATA_REF_FORBIDDEN:' + ref['path'])
                if ref['path'] in seen_code_paths:
                    check(seen_code_paths[ref['path']] == ref['sha256'], 'SHARED_CODE_HASH_DISAGREES:' + ref['path'])
                    continue
                seen_code_paths[ref['path']] = ref['sha256']
                live = under(workspace, ref['path'])
                if live.is_file():
                    check(digest(live) == ref['sha256'], 'LIVE_CODE_SHA256_MISMATCH:' + ref['path'])
                    live_checked.append(ref['path'])
                else:
                    unavailable.append(ref['path'])
                    if require_live_code:
                        errors.append('REQUIRED_LIVE_CODE_MISSING:' + ref['path'])
        check(referenced_invariants == set(invariant_refs), 'INVARIANTS_WITHOUT_MODULE_OBLIGATION:' + ','.join(sorted(set(invariant_refs) - referenced_invariants)))
        # Only current package navigation is checked. Preserved source Markdown
        # snapshots retain historical relative links as unmodified source data.
        for filename in ('README.md', '项目框架设计.md'):
            document = framework_root / filename
            check(document.is_file(), 'FRAMEWORK_DOCUMENT_MISSING:' + filename)
            if document.is_file():
                links, failures = markdown_links(document, framework_root)
                checked_links.extend(filename + ':' + item for item in links)
                errors.extend(failures)
        main = framework_root / '项目框架设计.md'
        if main.is_file():
            mentioned = set(re.findall(r'\bMOD\d{2}\b', main.read_text(encoding='utf-8-sig')))
            check(mentioned == MODULE_IDS, 'MAIN_DOCUMENT_MODULE_INDEX_MISMATCH')
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        errors.append('CONSISTENCY_INPUT_ERROR:' + str(exc))

    if unavailable:
        warnings.append('external_code_unavailable_offline: runtime sources are intentionally outside the document archive; no live source verification claimed for missing paths')
    if source_drift:
        warnings.append('ORIGINAL_SOURCE_CHANGED_SINCE_CAPTURE: preserved snapshots remain the versioned design/evidence authority')
    return {
        'kind': 'framework_document_snapshot_consistency',
        'generated_at': datetime.now(timezone.utc).isoformat(),
        'passed': not errors, 'errors': errors, 'warnings': warnings,
        'baseline_counts': counts, 'traceability_counts': traceability_counts,
        'module_count': len(modules),
        'local_links_checked': len(checked_links),
        'live_code_required': require_live_code,
        'live_code_files_checked': len(live_checked),
        'external_code_status': 'external_code_unavailable_offline' if unavailable else 'live_code_hashes_checked',
        'external_code_unavailable_paths': unavailable,
        'original_source_drift_paths': source_drift,
        'runtime_AVs_executed_by_this_check': 0,
        'attestations_issued_by_this_check': 0,
        'limitations': [
            'Only document navigation, frozen snapshots, indices, references and available source hashes are checked.',
            'File existence or a matching hash does not prove capability implementation or runtime behavior.',
            'Component reports and successful local AV01 candidate observations are not complete original-profile AV acceptance.',
            'No runtime AV, target scan, credential signing, AI invocation or customer communication is performed.',
        ],
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--workspace', type=Path, default=None)
    parser.add_argument('--require-live-code', action='store_true')
    parser.add_argument('--output', type=Path, help='optional JSON report path inside framework root')
    args = parser.parse_args(argv)
    framework_root = args.root.resolve()
    result = validate(framework_root, args.workspace or framework_root.parent, args.require_live_code)
    rendered = json.dumps(result, ensure_ascii=False, indent=2) + '\n'
    if args.output:
        output = args.output if args.output.is_absolute() else framework_root / args.output
        output = output.resolve()
        if not output.is_relative_to(framework_root) or output.exists() and output.is_dir():
            parser.error('--output must name a report file within framework root')
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding='utf-8')
    sys.stdout.write(rendered)
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
