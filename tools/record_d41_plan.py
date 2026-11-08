"""D41 documentation/evidence recorder. Standard-library file IO only.

No target import, subprocess, network, database, engine, test or lifecycle calls.
"""
from pathlib import Path
from datetime import datetime, timezone
import argparse
import copy
import hashlib
import json
import uuid

ROOT = Path(__file__).resolve().parents[1]
BASE = '实施记录/D40_验收与引用基线_20261031.json'
BASE_SHA = '929169d1474e3866681f3494478eb9b67b20761f9b455a9ee24a2527a10dbf35'
UP = 'calibration/security-baseline-v1/third-party/owasp-python-f1291485808b66e20ddb6b01b10dc71b3df8c8ba'
PLAN = '规划/冻结计划/D41_process_crypto_revision_v1.json'
MODELS = '规划/冻结计划/D41_process_crypto_models_v1.json'
CAUSES = '实施记录/D41_三漏项根因证据_v1.json'
PACK = 'python-process-crypto/0.1.0-rc1'
NEW_IDS = ['PY.PROCESS.SHELL-ARGV-002', 'PY.PROCESS.MODELED-FLOW-003', 'PY.CRYPTO.HASHLIB-NEW-002']
FOCUS = ['00165', '00166', '00350', '00512', '00054', '00057', '00055', '00056']
MISSES = ['00165', '00166', '00054']


def read(p):
    return json.loads(Path(p).read_text(encoding='utf-8-sig'))


def sha(p):
    h = hashlib.sha256()
    with Path(p).open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def ref(p):
    p = Path(p).resolve()
    return {'path': p.relative_to(ROOT).as_posix(), 'bytes': p.stat().st_size, 'sha256': sha(p)}


def save(p, value):
    p = Path(p)
    p.parent.mkdir(parents=True, exist_ok=True)
    data = value if isinstance(value, bytes) else (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode('utf-8')
    with p.open('xb') as stream:
        stream.write(data)


def require(ok, why):
    if not ok:
        raise ValueError(why)


def folder():
    p = Path((ROOT / '_work/d41_current.txt').read_text(encoding='utf-8').strip()).resolve()
    require(p.is_relative_to(ROOT / 'runtime/d41/review'), 'FOLDER_SCOPE')
    return p


def bootstrap():
    require(sha(ROOT / BASE) == BASE_SHA, 'PRIOR_BASELINE_IDENTITY')
    base = read(ROOT / BASE)
    f = ROOT / 'runtime/d41/review' / ('plan-' + datetime.now().strftime('%Y%m%d-%H%M%S') + '-' + uuid.uuid4().hex[:8])
    f.mkdir(parents=True)
    for row in base['files']:
        p = ROOT / row['path']
        require(p.stat().st_size == row['bytes'] and sha(p) == row['sha256'], 'PRIOR_SOURCE:' + row['path'])
        save(f / 'before/source' / row['path'], p.read_bytes())
    save(f / 'before/source-manifest.json', base['files'])
    originals = []
    for prefix in ('runtime/security', 'runtime/d34/acceptance', 'runtime/d35/review', 'runtime/d36',
                   'runtime/d37', 'runtime/d38', 'runtime/d39', 'runtime/d40',
                   'tools/security-engines', 'rules', 'calibration', 'releases'):
        originals.extend(ref(p) for p in sorted((ROOT / prefix).rglob('*')) if p.is_file())
    save(f / 'before/originals.json', originals)
    save(f / 'before/verified.json', {'prior_references': len(base['files']), 'old_original_files': len(originals),
                                     'prior_baseline_sha256': BASE_SHA})
    (ROOT / '_work/d41_current.txt').write_text(str(f), encoding='utf-8')
    print(json.dumps({'folder': str(f), 'prior_references': len(base['files']), 'old_original_files': len(originals)}))


def freeze():
    f = folder()
    d39 = Path((ROOT / '_work/d39_current.txt').read_text(encoding='utf-8').strip())
    ds_path = ROOT / 'calibration/security-baseline-v1/d36-sql-regression.json'
    ds = read(ds_path)
    raw_path = d39 / 'run/artifacts/stdout.json'
    raw = read(raw_path)
    normal_path = d39 / 'run/artifacts/result.json'
    normal = read(normal_path)
    require(raw['version'] == '1.179.0' and not raw['errors'] and not raw['skipped_rules']
            and len(raw['paths']['scanned']) == 16, 'OLD_RUN_COMPLETENESS')
    require(len(raw['results']) == len(normal['observations']) == 11, 'OLD_RAW_NORMALIZED_COUNTS')
    causes = []
    semantics = {
        '00165': {
            'confirmed': ['旧接收点只覆盖os.system/popen及subprocess显式shell=True，不含显式解释器argv。',
                          '第57行没有shell=True；列表先append再pop后索引读取，另有有界容器传播需求。'],
            'not_proven': ['未执行消融，无法分离列表传播缺失对旧引擎的额外贡献；不能由shell=False认定无解释器。'],
            'spans': {'request_read': [31, 33], 'list_transfer': [35, 42], 'interpreter_argv': [48, 55], 'sink': [57, 57]},
            'cause_status': 'sink_shape_gap_confirmed_container_contribution_unmeasured',
        },
        '00166': {
            'confirmed': ['第31行请求读取与旧source形态一致，第53行shell=True与旧sink形态一致。',
                          '同字面键字典写入/读取后经格式化和+=拼接；旧规则未显式建模该传播。',
                          '旧原始JSON已经无该文件候选，并非平台归一化或规则ID映射丢失。'],
            'not_proven': ['字典读写、格式化、+=中的精确失流点未做CE1.179.0消融；不能断言字典是唯一根因或引擎缺陷。'],
            'spans': {'request_read': [31, 33], 'same_key_transfer': [35, 39], 'string_transfer': [45, 50], 'sink': [53, 53]},
            'cause_status': 'source_to_sink_chain_gap_localized_exact_breakpoint_pending',
        },
        '00054': {
            'confirmed': ['第64行使用hashlib.new的md5字面算法参数；旧规则仅覆盖md5/sha1命名构造器及DES。',
                          '弱算法候选不要求外部输入污染；第41–47行最终选择常量，不得伪造Cookie到摘要的数据流。',
                          '同批00057的命名md5构造器已在原始结果报告，可作相邻API对照。'],
            'not_proven': ['未运行新写法，不能把规则形态补齐计划写成已报告或密码学用途已确认。'],
            'spans': {'constant_selection': [41, 47], 'constructor': [64, 65], 'usage_context': [67, 73]},
            'cause_status': 'constructor_shape_gap_confirmed_not_taint_failure',
        },
    }
    csv = ROOT / UP / 'expectedresults-0.1.csv'
    csv_lines = csv.read_text(encoding='utf-8-sig').splitlines()
    for number in MISSES:
        case = next(c for c in ds['cases'] if c['id'] == 'owasp-benchmarktest' + number)
        verdict_path = d39 / 'run/cases' / (case['id'] + '.verdict.json')
        verdict = read(verdict_path)
        source = ROOT / UP / 'testcode' / ('BenchmarkTest' + number + '.py')
        historical_source = d39 / 'run/cases' / (case['id'] + '.source.py')
        require(case['expected'] and verdict['classification'] == 'FN', 'OLD_FN')
        require(sha(source) == sha(historical_source) == verdict['source']['sha256'], 'SAME_REAL_SOURCE')
        require(case['path'] in raw['paths']['scanned'] and not any(x['path'] == case['path'] for x in raw['results'])
                and not any(x['source']['path'] == case['path'] for x in normal['observations']), 'NO_RAW_OR_NORMALIZED_HIT')
        require(sha(csv) == case['expected_source']['file_sha256'], 'UPSTREAM_LABEL_HASH')
        row = csv_lines[case['expected_source']['line'] - 1]
        require(row.split(',') == ['BenchmarkTest' + number, 'cmdi' if number in ('00165', '00166') else 'hash',
                                   'true', '78' if number in ('00165', '00166') else '328'], 'EXACT_UPSTREAM_CSV_ROW')
        causes.append({'case': case, 'old_classification': 'FN', 'source': ref(source),
                       'historical_source': ref(historical_source), 'old_verdict': ref(verdict_path),
                       'raw_observation_count': 0, 'normalized_observation_count': 0,
                       'upstream_csv': {**ref(csv), 'row': row, 'line': case['expected_source']['line']}, **semantics[number]})
    evidence_paths = [raw_path, normal_path, d39 / 'run/evaluation.json', d39 / 'run/comparison.json',
                      d39 / 'run/artifacts/dataflow.txt', d39 / 'run/artifacts/source-manifest.json',
                      ROOT / 'rules/security-baseline/0.1.0/rules.json',
                      ROOT / 'rules/python-sql-flow/0.1.0-rc1/baseline.json', ds_path, csv]
    for p in evidence_paths:
        save(f / 'inputs' / p.relative_to(ROOT), p.read_bytes())
    save(ROOT / CAUSES, {'schema': 'd41-static-root-cause-evidence/v1', 'analysis_kind': 'read_existing_material_only',
                        'not_new_engine_run_or_accuracy_evaluation': True, 'cases': causes,
                        'raw_and_normalized_old_findings': 11, 'raw_errors': [], 'raw_skipped_rules': [],
                        'old_task_id': 'st-28fa2584820754758acbe20b04e6a5c6',
                        'old_evaluation_id': 'ev-ad2fb5830fa850f5a4903ee7250593a7',
                        'references': [ref(p) for p in evidence_paths]})
    entries = [
        ('P01', True, 'process', '明确解释器argv，命令文本含请求值；直接赋值传递', [NEW_IDS[0]]),
        ('P02', True, 'process', '三个元素的局部列表append、一次pop(0)、固定索引选择请求值，再构成解释器argv；00165模型', [NEW_IDS[0]]),
        ('P03', True, 'process', '同字面键单写/读取，经格式化及+=后送显式shell=True；00166模型，消融完整链', [NEW_IDS[1]]),
        ('P04', True, 'process', '请求直接赋值，经相同格式化及+=送shell=True；消融无字典链', [NEW_IDS[1]]),
        ('P05', True, 'process', '同键字典传递，经格式化直接赋值送shell=True；消融无+=链', [NEW_IDS[1]]),
        ('P06', True, 'process', '请求直接赋值，经格式化直接赋值送shell=True；消融基础链', [NEW_IDS[1]]),
        ('N01', False, 'process', '非解释器程序参数数组；请求仅作为独立数据参数'),
        ('N02', False, 'process', '解释器命令文本全为常量，未接请求值'),
        ('N03', False, 'process', '局部字典另一个键含请求，读取的字面键为常量；防整字典污染'),
        ('N04', False, 'process', '同键请求写入后被常量覆盖，最终只读常量；禁止多写读取点补源'),
        ('N05', False, 'process', '同P02列表及pop(0)，但固定索引选择常量；防整列表污染'),
        ('N06', False, 'process', '非解释器原生程序显式shell=False，独立数据参数'),
        ('N07', False, 'process', '函数含请求读取但未进入命令变量；防按同函数出现即关联'),
        ('N08', False, 'process', '固定解释器只作脚本文件模式，不启用-c或/c；本规则范围内不报，不代表一般安全'),
        ('P07', True, 'crypto', 'hashlib.new的md5字面算法，位置参数；00054模型', [NEW_IDS[2]]),
        ('P08', True, 'crypto', 'hashlib.new的sha1字面算法，位置参数', [NEW_IDS[2]]),
        ('P09', True, 'crypto', 'hashlib.new的md5字面算法，name关键字参数', [NEW_IDS[2]]),
        ('P10', True, 'crypto', 'md5字面算法且usedforsecurity=False，仍记录算法候选并保留非安全用途声明，不升级漏洞结论', [NEW_IDS[2]]),
        ('N09', False, 'crypto', 'hashlib.new的sha256字面算法'),
        ('N10', False, 'crypto', 'hashlib.new的sha384字面算法；00055邻近对照'),
        ('N11', False, 'crypto', 'hashlib.new的sha512字面算法；00056邻近对照'),
        ('N12', False, 'crypto', 'hashlib.new的sha3_256字面算法'),
        ('N13', False, 'crypto', '非hashlib对象的同名new方法和md5字符串；禁止任意new调用匹配'),
        ('N14', False, 'crypto', '弱构造器文本只出现在注释或字符串，不是调用'),
    ]
    models = []
    for item in entries:
        mid, expected, family, description, *eligible = item
        models.append({'id': 'd41-' + mid.lower(), 'expected_candidate': expected, 'family': family,
                       'description': description, 'eligible_new_rule_ids': eligible[0] if eligible else NEW_IDS[:2] if family == 'process' else NEW_IDS[2:],
                       'oracle_kind': 'predeclared_model_contract_not_independent_vulnerability_truth',
                       'source_status': 'not_authored', 'source_sha256': None, 'expected_line_range': None})
    save(ROOT / MODELS, {'schema': 'd41-planned-model-contract/v1', 'id': 'python-process-crypto-models-v1',
                        'models': models, 'total': 24, 'positive': 10, 'normal': 14,
                        'rules_or_model_source_written': False,
                        'ablation': {'ids': ['d41-p03', 'd41-p04', 'd41-p05', 'd41-p06'],
                                     'factors': ['same-literal-key dictionary transfer', 'string += transfer'],
                                     'old_baseline_comparison_required_before_unique_cause_claim': True,
                                     'not_part_of_accuracy_denominator': True}})
    focus_cases = [copy.deepcopy(next(c for c in ds['cases'] if c['id'] == 'owasp-benchmarktest' + number)) for number in FOCUS]
    cumulative_cases = copy.deepcopy(ds['cases'])
    for case in focus_cases + cumulative_cases:
        if case.get('cwe') == 'CWE-78' or case['id'].startswith('model-py-process-'):
            case['rule_ids'] = list(dict.fromkeys(case['rule_ids'] + NEW_IDS[:2]))
        if case.get('cwe') == 'CWE-328' or case['id'].startswith('model-py-crypto-'):
            case['rule_ids'] = list(dict.fromkeys(case['rule_ids'] + NEW_IDS[2:]))
    old_pack = ROOT / 'rules/python-sql-flow/0.1.0-rc1'
    plan = {
        'schema': 'd41-process-crypto-revision-plan/v1', 'id': 'python-process-crypto-revision/1.0.0',
        'state': 'scope_frozen_implementation_pending', 'current_product_version': '0.24.0rc3',
        'planned_product_version_when_code_changes': '0.25.0rc1',
        'goals': ['G-PLAN', 'G-SECURITY', 'G-EVIDENCE', 'G-RETEST', 'G-ADAPT'],
        'implementation_authorized': False, 'execution_authorized': False, 'execution_enabled': False,
        'this_round': 'existing-material analysis and independent plan only',
        'prior_baseline': {'path': BASE, 'sha256': BASE_SHA}, 'root_causes': ref(ROOT / CAUSES),
        'models': ref(ROOT / MODELS), 'D36_binding': ref(ROOT / '规划/冻结计划/D36_sql_artifact_binding_v1.json'),
        'new_package': {'id': PACK, 'default': False, 'status': 'reserved_not_created',
                        'manifest_sha256': None, 'rules_sha256': None, 'actual_artifact_binding_sha256': None,
                        'new_rule_ids': NEW_IDS, 'total_rules_in_cumulative_mode': 13,
                        'configs': [{'path': 'rules.json', 'purpose': 'three new process/crypto rules', 'sha256': None},
                                    {'path': 'sql.json', 'byte_identical_source': ref(old_pack / 'rules.json')},
                                    {'path': 'baseline.json', 'byte_identical_source': ref(old_pack / 'baseline.json')}],
                        'prohibition': 'no old-rule edits, ID reuse with changed semantics, default replacement, or benchmark-name/route/key hardcoding'},
        'engine': {'name': 'Semgrep CE', 'version': '1.179.0', 'platform': 'linux/amd64',
                   'image': 'semgrep/semgrep@sha256:cab19964e6c93019934252a9cd591d9b27df1e5b5d1734b26f4069ae51c295f8',
                   'config_digest': 'sha256:c361441b8fc8ab44d8e539b9adee2eb5ee3581c58b48accac1d138e2978e5a7e',
                   'identity_policy': 'semgrep-oci-identity/v2',
                   'new_syntax_and_model_validation': 'not_executed; current docs are not proof of this fixed CE feature support'},
        'adapter': {'new_id': 'semgrep-process-crypto-adapter/v1', 'status': 'not_implemented',
                    'reuse': 'existing isolated lifecycle and raw JSON plus same-invocation stderr text capture/byte-range verification',
                    'do_not_mutate': ['semgrep-sql-adapter/v4', 'semgrep-specification/v4', 'old SQL package binding and calibration datasets'],
                    'new_specification_schema': 'semgrep-process-crypto-specification/v1',
                    'selection': 'explicit package+dataset+source+engine+plan+artifact digests; selection alone must not start a task; mismatches reject, no fallback'},
        'rule_scope': [
            {'id': NEW_IDS[0], 'cwe': 'CWE-78', 'method': 'bounded intraprocedural modeled taint',
             'include': 'subprocess.run of explicit interpreter argv with command mode; direct argv or bounded local append construction',
             'interpreter_pairs': [['sh', '-c'], ['/bin/sh', '-c'], ['bash', '-c'], ['/bin/bash', '-c'], ['cmd.exe', '/c']],
             'input_model': 'Flask form.get request read; explicit assignment and format; selected local list elements only',
             'list_bound': 'up to three append elements, at most one pop(0), constant read index 0 or 1, no alias/escape/other mutations',
             'platform_note': '00165 POSIX branch is the scoped shape; its cmd.exe -c branch is not proof of valid Windows command semantics',
             'exclude': 'arbitrary shell=False arrays, native program data args, shell script-file mode, unknown interpreters or flags'},
            {'id': NEW_IDS[1], 'cwe': 'CWE-78', 'method': 'bounded intraprocedural modeled taint',
             'include': 'Flask form.get to subprocess.run(..., shell=True) via direct assignment or same-literal-key single-write dictionary, format and +=',
             'dictionary_bound': 'local fresh dictionary, unique literal write/read key, no overwrite/alias/dynamic key; never mark all keys tainted',
             'exclude': 'different-key constants, constant overwrites, discarded request value, wrappers or cross-function flow',
             'proof_note': 'model-source associations and actual engine-provided trace points must be separate; no synthesized trace'},
            {'id': NEW_IDS[2], 'cwe': 'CWE-328', 'method': 'API pattern candidate, not taint',
             'include': 'hashlib.new literal md5 or sha1; positional or name keyword algorithm; usedforsecurity declaration retained',
             'exclude': 'other algorithms, dynamic algorithm strings, unrelated .new, comments/strings',
             'conclusion': 'weak-algorithm API observation requiring purpose review; not a confirmed exploitable issue'}],
        'source': {'project': 'OWASP BenchmarkPython', 'commit': 'f1291485808b66e20ddb6b01b10dc71b3df8c8ba',
                   'license': 'GPL-3.0', 'local_root': UP,
                   'acquisition': 'existing pinned local copy; do not fetch another commit',
                   'upstream_url': 'https://github.com/OWASP-Benchmark/BenchmarkPython/tree/f1291485808b66e20ddb6b01b10dc71b3df8c8ba',
                   'labels': ref(csv), 'original28_manifest': ref(ds_path),
                   'focus_files': [ref(ROOT / UP / 'testcode' / ('BenchmarkTest' + number + '.py')) for number in FOCUS]},
        'datasets_planned_not_registered': [
            {'id': 'python-process-crypto-models-v1', 'units': 24, 'positive': 10, 'normal': 14,
             'configs': ['rules.json'], 'source_bytes_pending_freeze': True},
            {'id': 'owasp-python-process-crypto-eight-v1', 'units': 8, 'positive': 4, 'normal': 4,
             'configs': ['rules.json', 'baseline.json'], 'cases': focus_cases},
            {'id': 'python-process-crypto-sql-compat-v1', 'units': 16, 'positive': 4, 'normal': 12,
             'configs': ['rules.json', 'sql.json'], 'original_dataset': ref(ROOT / 'calibration/security-baseline-v1/d36-sql-models.json')},
            {'id': 'python-process-crypto-regression-v1', 'units': 28, 'source_files': 16, 'source_bytes': 25323,
             'configs': ['rules.json', 'sql.json', 'baseline.json'], 'cases': cumulative_cases,
             'strata_expected': {'original16_models': {'TP': 8, 'TN': 8, 'FP': 0, 'FN': 0},
                                 'upstream12': {'TP': 6, 'TN': 6, 'FP': 0, 'FN': 0}},
             'expectation_is_goal_not_measured_result': True}],
        'future_execution_gates': [
            {'stage': 'A0', 'name': 'old-baseline four-model ablation', 'tasks_max': 1,
             'inputs': ['d41-p03', 'd41-p04', 'd41-p05', 'd41-p06'], 'config': 'unchanged old security-baseline/0.1.0',
             'purpose': 'localize 00166 exact loss before a unique-cause claim; every miss retained, not an accuracy score'},
            {'stage': 'A1', 'name': 'syntax and engineering contracts', 'syntax_invocations_max': 1,
             'gate': 'new package actual hashes frozen; CE syntax errors/skipped/unsupported constructs block; wrong bindings and missing evidence reject'},
            {'stage': 'A2', 'name': 'new24 models', 'tasks_max': 1,
             'gate': '10 positive candidate units, 14 normal units, no FP/FN/unassessable; real trace for process, location for crypto'},
            {'stage': 'B', 'name': 'eight upstream units', 'tasks_max': 1,
             'gate': '4TP/4TN including three original misses and old 00057 retained; raw sources and labels unchanged'},
            {'stage': 'C', 'name': 'SQL16 compatibility and original28 cumulative regression', 'tasks_max': 2,
             'gate': 'SQL16 4TP/12TN; original16 models 8TP/8TN and upstream12 6TP/6TN; preserve all prior hits and no new FP'},
            {'stage': 'D', 'name': 'new-adapter cancellation/restart', 'tasks_max': 0,
             'gate': 'not included in A-C; requires separately frozen scope and explicit authorization; D40 not inherited'}],
        'evidence_requirements': [
            'immutable new manifest+config+model source+dataset+expected line/label mapping digests before any execution; do not fill old null fields',
            'full task/request/snapshot/plan/engine/adapter/active-config identities and native invocation/resource receipts',
            'raw JSON stdout and same-invocation text stderr/dataflow bytes; no second invocation pretending to be same-run evidence',
            'process findings: matching rule/path/sink/actual source bytes and genuine engine text trace; model-origin association separate, not synthetic trace',
            'crypto findings: original JSON pointer and API source span, literal algorithm and use-context ref; no artificial taint trace requirement',
            'errors/skips/unscanned/missing or mismatched dataflow = unassessable/block, never TN or confirmed hit',
            'per-unit verdicts and old/new comparison with unchanged source+oracle; duplicate rule observations retain both origins without double-counting units',
            'new24, targeted8, SQL16 and original28 report separately; overlapping units not independent samples; no pooled accuracy claim',
            'retain failed first attempts/raw JUnit and all old evaluations, cancelled outputs and manifests; new binding/reference baseline only',
            'actual original container exit/remove/full-ID absence and helper release; ACK not release; unknown state retains cleanup responsibility'],
        'runtime_constraints_when_later_authorized': {'network': 'none', 'root_source_rules': 'read_only',
            'user': '65532:65532', 'cpu': 2, 'memory_mib': 1536, 'pids': 128, 'timeout_seconds': 300,
            'tmpfs_mib': 256, 'target_application_execution': False, 'source_module_execution': False,
            'no_auto_retries_or_scope_expansion': True},
        'implementation_touchpoints_planned_only': ['new package and notice/model-source references',
            'new opt-in pack loader and independent adapter/specification',
            'versioned dispatch in semgrep_tasks and API selection plus minimal existing UI selector',
            'new calibration dataset registration and per-rule evidence gate without reinterpreting old evaluations',
            'new engineering negative cases, model sources and source/line digests; product version bump only when implemented'],
        'coverage_gaps': ['00166 unique loss point not experimentally isolated', 'new package/adapter/models not authored or CE-validated',
            'same-function bounded containers only; no aliases/dynamic keys/multi-write/loops/cross-file/cross-function guarantee',
            'only listed subprocess.run/interpreter pairs; no arbitrary wrappers, PowerShell or extra subprocess APIs',
            'literal hashlib.new algorithms only; not all weak cryptography, contexts or aliases',
            'actual project accuracy, runtime reachability, exploitability and Windows execution unverified'],
        'user_preparation': {'new_project_account_install_or_app_start_needed': False,
            'keep': ['existing pinned upstream source/CSV', 'D36 and default rule packs', 'D39/D40 results', 'fixed local Semgrep OCI image'],
            'if_missing': 'report exact missing path/hash; recover from pinned original source only and refreeze if bytes differ'},
        'official_semantic_references': [
            {'url': 'https://docs.python.org/3.13/library/subprocess.html', 'role': 'argument and explicit interpreter semantics'},
            {'url': 'https://docs.python.org/3.13/library/hashlib.html', 'role': 'generic constructor, named algorithm and usedforsecurity context'},
            {'url': 'https://docs.semgrep.dev/writing-rules/data-flow/taint-mode/advanced', 'role': 'propagation/model terminology, not fixed CE compatibility proof'}],
        'automatic_next_action': False,
    }
    save(ROOT / PLAN, plan)
    save(f / 'frozen-plan.json', (ROOT / PLAN).read_bytes())
    save(f / 'plan-identity.json', {'plan': ref(ROOT / PLAN), 'models': ref(ROOT / MODELS), 'causes': ref(ROOT / CAUSES)})
    print(json.dumps(read(f / 'plan-identity.json'), ensure_ascii=False))


def seal():
    f = folder()
    identity = read(f / 'plan-identity.json')
    for row in identity.values():
        require(ref(ROOT / row['path']) == row, 'FROZEN_D41_DOCUMENT_CHANGED')
    plan, models = read(ROOT / PLAN), read(ROOT / MODELS)
    require(not plan['execution_authorized'] and not plan['implementation_authorized']
            and plan['new_package']['manifest_sha256'] is None
            and not (ROOT / 'rules/python-process-crypto/0.1.0-rc1').exists(), 'PLAN_NOT_IMPLEMENTATION')
    require(len(models['models']) == 24 and sum(x['expected_candidate'] for x in models['models']) == 10, 'MODEL_COUNTS')
    require(all(x['source_sha256'] is None and x['source_status'] == 'not_authored' for x in models['models']), 'MODEL_SOURCE_NOT_FABRICATED')
    require(sha(ROOT / BASE) == BASE_SHA, 'OLD_BASELINE_PRESERVED')
    old_ds = read(ROOT / 'calibration/security-baseline-v1/d36-sql-regression.json')
    new_ds = next(x for x in plan['datasets_planned_not_registered'] if x['units'] == 28)
    for old, new in zip(old_ds['cases'], new_ds['cases']):
        require({k: v for k, v in old.items() if k != 'rule_ids'} == {k: v for k, v in new.items() if k != 'rule_ids'}
                and set(old['rule_ids']) <= set(new['rule_ids']), 'ORIGINAL28_ORACLE_UNCHANGED')
    originals = read(f / 'before/originals.json')
    for row in originals:
        require(ref(ROOT / row['path']) == row, 'OLD_ORIGINAL_CHANGED:' + row['path'])
    current_docs = {'DEVELOPMENT.md', '规划/路线.md'}
    old = read(f / 'before/source-manifest.json')
    for row in old:
        if row['path'] not in current_docs:
            require(ref(ROOT / row['path']) == row, 'OLD_REFERENCE_CHANGED:' + row['path'])
    require(len((ROOT / 'DEVELOPMENT.md').read_text(encoding='utf-8').splitlines()) <= 60, 'MANUAL_LINE_BUDGET')
    summary = {'schema': 'd41-document-review-summary/v1', 'completed_utc': datetime.now(timezone.utc).isoformat(),
        'file_reference_review_completed': True, 'not_engine_or_test_acceptance': True, 'current_product_version': '0.24.0rc3',
        'plan_sha256': sha(ROOT / PLAN), 'new_package_reserved_only': PACK,
        'root_causes': {'00165': 'confirmed_sink_shape_gap', '00054': 'confirmed_constructor_shape_gap',
                        '00166': 'propagation_chain_localized_exact_breakpoint_pending'},
        'planned_models': {'total': 24, 'positive': 10, 'normal': 14},
        'old_original_files_unchanged': len(originals), 'prior_reference_files': len(old),
        'unchanged_prior_references_except_two_closeout_documents': len(old) - 2,
        'actions': {'new_engine_or_target_checks': 0, 'tests': 0, 'builds': 0, 'platform_lifecycle': 0,
                    'target_application_starts': 0, 'rule_edits': 0, 'source_or_label_edits': 0, 'new_evaluations': 0},
        'implementation_or_execution_authorized': False, 'human_person_days': None}
    save(f / 'summary.json', summary)
    names = {x['path'] for x in old} | {PLAN, MODELS, CAUSES, 'tools/record_d41_plan.py',
        '实施记录/D41_三漏项修订计划任务卡.md', '实施记录/D41_三漏项原因与计划冻结记录_20261031.md',
        '交付文档/D41_修订计划与下一步.md'}
    baseline = ROOT / '实施记录/D41_计划与引用基线_20261031.json'
    save(baseline, {'schema': 'd41-planning-reference-baseline/v1', 'product_version': '0.24.0rc3',
        'new_product_release': False, 'not_execution_authorization': True, 'prior_baseline': {'path': BASE, 'sha256': BASE_SHA},
        'allowed_documentation_changes': sorted(current_docs), 'plan_sha256': sha(ROOT / PLAN),
        'summary_sha256': sha(f / 'summary.json'), 'files': [ref(ROOT / n) for n in sorted(names)]})
    index = [ref(p) | {'path': p.relative_to(f).as_posix()} for p in sorted(f.rglob('*')) if p.is_file()]
    save(f / 'evidence-index.json', {'schema': 'd41-document-evidence-index/v1', 'private_local_not_customer_export': True,
                                   'reference_baseline_sha256': sha(baseline), 'files': index})
    print(json.dumps({'plan_frozen_not_run': True, 'plan_sha256': sha(ROOT / PLAN),
                      'old_original_files_unchanged': len(originals), 'reference_files': len(names),
                      'reference_baseline_sha256': sha(baseline)}, ensure_ascii=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['bootstrap', 'freeze', 'seal'])
    action = parser.parse_args().action
    {'bootstrap': bootstrap, 'freeze': freeze, 'seal': seal}[action]()
