"""冻结原预期回归与E原创模型分层：旧资料不重写、不下载新项目、不运行检查。"""
from copy import deepcopy
import argparse
import hashlib
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
for part in ('', 'src', 'tests'):
    sys.path.insert(0, str(ROOT / part))
from product_console.security.native_candidate import load
from verification.d134.acquire import put, ref
from verification.d140 import runner

HOME = runner.HOME


def material_groups(path, expected_reference):
    """先全量验身份和预期再写源码；坏的后置用例不能留下半份获准资料。"""
    if ref(path) != expected_reference:
        raise ValueError('D140_MODEL_MATERIAL_CHANGED')
    document = json.loads(path.read_bytes())
    if (document.get('schema') != 'e0013-native-materials/1'
            or document.get('author_owned') is not True
            or document.get('source_execution') is not False
            or document.get('native_executed') is not False
            or document.get('not_independent_holdout') is not True):
        raise ValueError('D140_MODEL_MATERIAL_IDENTITY')
    groups = document.get('groups')
    if not isinstance(groups, list) or len(groups) != 2 or {g['name'] for g in groups} != {'python', 'javascript'}:
        raise ValueError('D140_TWO_MODEL_STRATA_REQUIRED')
    result, ids, staged = [], set(), []
    rules = {'native.command', 'native.path', 'native.sql', 'native.ssrf'}
    for group in groups:
        language = group['name']
        destination = HOME / 'models/sources' / language
        files, names, folded_names, texts = [], set(), set(), {}
        for item in group['files']:
            from product_console.security.contracts import relative_path
            name = relative_path(item['path'])
            folded = name.casefold()
            if (folded in folded_names or item['language'] != language
                    or not isinstance(item['content'], str)):
                raise ValueError('D140_MODEL_SOURCE_TYPE')
            if any(folded.startswith(previous + '/') or previous.startswith(folded + '/')
                   for previous in folded_names):
                raise ValueError('D140_MODEL_SOURCE_PATH_COLLISION')
            names.add(name)
            folded_names.add(folded)
            texts[name] = item['content']
            raw = item['content'].encode('utf-8')
            if (('sha256' in item and item['sha256'] != hashlib.sha256(raw).hexdigest())
                    or ('bytes' in item and item['bytes'] != len(raw))):
                raise ValueError('D140_MODEL_SOURCE_IDENTITY')
            target = destination / name
            if target.exists():
                raise ValueError('D140_MODEL_SOURCE_ALREADY_EXISTS')
            # Windows路径别名与非目录祖先在任何put之前拒绝，避免先写半份资料。
            from product_console.local_projects import ordinary
            ordinary(target)
            if any(p.exists() and not p.is_dir() for p in target.parents if p.is_relative_to(HOME)):
                raise ValueError('D140_MODEL_SOURCE_PARENT_NOT_DIRECTORY')
            staged.append((target, raw))
            source_ref = {'path': target.relative_to(ROOT).as_posix(), 'bytes': len(raw),
                          'sha256': hashlib.sha256(raw).hexdigest()}
            files.append({'path': name, 'language': language, 'bytes': len(raw),
                          'sha256': source_ref['sha256'], 'source_ref': source_ref})
        if not 1 <= len(files) <= 32 or sum(r['bytes'] for r in files) > 1024 * 1024:
            raise ValueError('D140_MODEL_SOURCE_LIMIT')
        cases = group['cases']
        if not isinstance(cases, list) or len(cases) != 10:
            raise ValueError('D140_MODEL_CASES_EMPTY')
        for case in cases:
            if (not isinstance(case['id'], str) or not case['id'].strip() or case['id'] in ids
                    or type(case['candidate_expected']) is not bool
                    or case['path'] not in names or case.get('rule_id') not in rules
                    or not isinstance(case.get('mechanism'), str) or not case['mechanism'].strip()
                    or case.get('purpose') not in ('positive', 'normal', 'unsupported_guard')
                    or type(case['start_line']) is not int or type(case['end_line']) is not int
                    or not 1 <= case['start_line'] <= case['end_line']):
                raise ValueError('D140_MODEL_CASE_IDENTITY')
            case_files = case.get('case_files')
            if (not isinstance(case_files, list) or not case_files
                    or len(case_files) != len(set(case_files)) or case['path'] not in case_files
                    or not set(case_files) <= names):
                raise ValueError('D140_MODEL_CASE_FILES')
            model_keys = [key for key in ('requires_model_target', 'forbidden_model_target') if key in case]
            if (len(model_keys) > 1 or any(not isinstance(case[key], str) or not case[key].strip()
                                         for key in model_keys)):
                raise ValueError('D140_MODEL_TARGET_CONTRACT')
            text = texts[case['path']]
            if (case['end_line'] > len(text.splitlines())
                    or case['candidate_expected'] != (case['purpose'] == 'positive')):
                raise ValueError('D140_MODEL_EXPECTATION_RANGE')
            ids.add(case['id'])
        result.append({'name': 'e0013-' + language + '-models', 'files': files, 'model_cases': cases})
    # 只到这里才物料化已验的30份作者源码；不执行其语句或安装其依赖。
    for target, raw in staged:
        target.parent.mkdir(parents=True, exist_ok=True)
        put(target, raw)
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--materials', required=True)
    parser.add_argument('--materials-sha256', required=True)
    args = parser.parse_args()
    path = Path(args.materials).resolve()
    if not path.is_relative_to(ROOT / '交付文档/引擎窗口'):
        raise ValueError('D140_MODEL_MATERIAL_SCOPE')
    expected = ref(path)
    if expected['sha256'] != args.materials_sha256:
        raise ValueError('D140_MODEL_MATERIAL_APPROVAL')
    original_path = ROOT / 'runtime/d134/evaluation-scope.json'
    original = json.loads(original_path.read_bytes())
    install, _, _, _ = load(ROOT, runner.REVISION)
    if original['workspace'] not in install['engineering_workspaces']:
        raise ValueError('D140_WORKSPACE_NOT_ADMITTED')
    put(HOME / 'candidate-install.json', install)
    scope = deepcopy(original)
    scope.update(version='pipeline-regression/0.1.0-rc1', primary_revision=runner.REVISION,
                 budget=dict(runner.BUDGET), method_ref=ref(HOME / 'candidate-install.json'),
                 data_use='development_regression', original_scope_ref=ref(original_path),
                 source_capacity_change=False, platform_import=False, production_admission=False)
    put(HOME / 'evaluation-scope.json', scope)
    models = deepcopy(scope)
    models.update(data_use='independent_engine_models', expected_case_count=None,
                  model_material_ref=expected, projects=material_groups(path, expected))
    models['expected_case_count'] = sum(len(p['model_cases']) for p in models['projects'])
    models['coverage_limits'] = ['仅原创模型的候选/不发布断言；未授予目标安全或独立准确率。']
    put(HOME / 'models/evaluation-scope.json', models)
    transition = {'schema': 'd140-source-use-transition/1', 'old_dataset_bytes_changed': False,
                  'source_data_original_scope': ref(original_path), 'current_use': 'development_regression',
                  'notice': '首次评估旧事实不回写；本次修复反馈后的复测不再称未见资料独立准确率。',
                  'D134_old_Docker_consumed_audit_only': 20, 'new_D140_budget': dict(runner.BUDGET),
                  'models_scope': ref(HOME / 'models/evaluation-scope.json'),
                  'regression_scope': ref(HOME / 'evaluation-scope.json'),
                  'model_case_count': models['expected_case_count']}
    put(HOME / 'preparation-result.json', transition)
    print(json.dumps(transition, ensure_ascii=False))


if __name__ == '__main__':
    main()
