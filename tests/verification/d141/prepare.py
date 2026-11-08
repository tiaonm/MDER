"""先校验全部作者资料及旧身份，再新增D141范围；不执行源码、引擎或目标。"""
import argparse
from copy import deepcopy
import hashlib
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
for part in ('', 'src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))
from product_console.local_projects import ordinary
from product_console.security.contracts import relative_path
from product_console.security.native_candidate import load
from verification.d141 import runner as r

HOME = r.HOME
BASELINE_HOME = 'runtime/d140/run-20261107-131817-ab4d26'
RULES = frozenset(('native.command', 'native.path', 'native.sql', 'native.ssrf'))


def future_ref(path, raw):
    """新文件摘要从实际待写字节计算，不用占位摘要或自引用。"""
    return {'path': Path(path).relative_to(ROOT).as_posix(), 'bytes': len(raw),
            'sha256': hashlib.sha256(raw).hexdigest()}


def inspect_materials(path, expected_reference):
    """所有语言、文件及最后一个负例都通过后，调用方才可开始任一put。"""
    path = ordinary(Path(path)).resolve()
    r.require(path.is_relative_to((ROOT / '交付文档/引擎窗口').resolve()), 'MODEL_MATERIAL_SCOPE')
    raw = r.read_ref(expected_reference)
    r.require(path == r.location(expected_reference['path']).resolve(), 'MODEL_MATERIAL_REFERENCE')
    value = r.document(raw)
    r.require(type(value) is dict and value.get('schema') == 'e0013-native-materials/1'
              and value.get('author_owned') is True and value.get('source_execution') is False
              and value.get('native_executed') is False and value.get('not_independent_holdout') is True,
              'MODEL_MATERIAL_IDENTITY')
    groups = value.get('groups')
    r.require(type(groups) is list and len(groups) == 2
              and all(type(g) is dict and type(g.get('name')) is str for g in groups)
              and {g['name'] for g in groups} == {'python', 'javascript'}, 'MODEL_TWO_STRATA')
    result, staged, identities = [], [], set()
    for group in groups:
        language = group['name']
        supplied = group.get('files')
        r.require(type(supplied) is list and 1 <= len(supplied) <= 32, 'MODEL_SOURCE_LIMIT')
        files, names, folded, texts = [], set(), set(), {}
        for item in supplied:
            r.require(type(item) is dict and type(item.get('path')) is str
                      and item.get('language') == language and type(item.get('content')) is str, 'MODEL_SOURCE_TYPE')
            name = relative_path(item['path'])
            r.require((language == 'python' and name.lower().endswith('.py'))
                      or (language == 'javascript' and name.lower().endswith(('.js', '.mjs', '.cjs'))), 'MODEL_SOURCE_LANGUAGE')
            key = name.casefold()
            r.require(key not in folded and not any(key.startswith(p + '/') or p.startswith(key + '/')
                                                   for p in folded), 'MODEL_SOURCE_COLLISION')
            names.add(name); folded.add(key); texts[name] = item['content']
            body = item['content'].encode('utf-8')
            r.require(('bytes' not in item or type(item['bytes']) is int and item['bytes'] == len(body))
                      and ('sha256' not in item or item['sha256'] == hashlib.sha256(body).hexdigest()), 'MODEL_SOURCE_IDENTITY')
            target = ordinary(HOME / 'targeted-models/sources' / language / name)
            r.require(not target.exists() and not any(p.exists() and not p.is_dir()
                      for p in target.parents if p.is_relative_to(HOME)), 'MODEL_SOURCE_OUTPUT_EXISTS')
            reference = future_ref(target, body)
            files.append({'path': name, 'language': language, 'bytes': len(body),
                          'sha256': reference['sha256'], 'source_ref': reference})
            staged.append((target, body))
        r.require(sum(f['bytes'] for f in files) <= 1024**2, 'MODEL_SOURCE_LIMIT')
        cases = group.get('cases')
        r.require(type(cases) is list and bool(cases), 'MODEL_CASES_EMPTY')
        for case in cases:
            r.require(type(case) is dict and type(case.get('id')) is str and bool(case['id'].strip())
                      and case['id'] not in identities and case.get('path') in names
                      and case.get('rule_id') in RULES and type(case.get('mechanism')) is str
                      and bool(case['mechanism'].strip()) and type(case.get('candidate_expected')) is bool,
                      'MODEL_CASE_IDENTITY')
            purpose = case.get('purpose')
            r.require(purpose in ('positive', 'normal', 'unsupported_guard')
                      and case['candidate_expected'] is (purpose == 'positive'), 'MODEL_PURPOSE')
            r.require(type(case.get('start_line')) is int and type(case.get('end_line')) is int
                      and 1 <= case['start_line'] <= case['end_line'] <= len(texts[case['path']].splitlines()),
                      'MODEL_CASE_RANGE')
            selected = case.get('case_files')
            r.require(type(selected) is list and bool(selected) and all(type(p) is str for p in selected)
                      and len(selected) == len(set(selected)) and case['path'] in selected
                      and set(selected) <= names, 'MODEL_CASE_FILES')
            targets = [key for key in ('requires_model_target', 'forbidden_model_target') if key in case]
            r.require(len(targets) <= 1 and all(type(case[key]) is str and bool(case[key].strip()) for key in targets),
                      'MODEL_TARGET_CONTRACT')
            identities.add(case['id'])
        result.append({'name': 'e0014-' + language + '-models', 'files': files, 'model_cases': deepcopy(cases)})
    return result, staged


def replace_method(scope, method_reference):
    value = deepcopy(scope)
    value.update(budget=deepcopy(r.BUDGET), method_ref=deepcopy(method_reference), primary_revision=r.REVISION)
    return value


def documents(material_path, material_reference, install, notes_ref=None):
    """准备四阶段完整字节；旧20模型、原源码及8预期元数据一律不改。"""
    groups, staged = inspect_materials(material_path, material_reference)
    if notes_ref is not None:
        # 这是作者模型自身的条件证据要求，不改原case、预期或比较器判据。
        notes_path = ordinary(Path(material_path)).resolve().parent / 'native-expectation-notes.json'
        r.require(r.location(notes_ref['path']).resolve() == notes_path, 'MODEL_NOTES_LOCATION')
        notes = r.document(r.read_ref(notes_ref))
        case_ids = {case['id'] for group in groups for case in group['model_cases']}
        r.require(type(notes) is list and len(notes) == 2, 'MODEL_NOTES_COUNT')
        seen = set()
        for note in notes:
            r.require(type(note) is dict and type(note.get('id')) is str and note['id'] in case_ids
                      and note['id'] not in seen and note.get('not_a_comparator_change') is True,
                      'MODEL_NOTES_IDENTITY')
            gaps = note.get('required_gaps')
            r.require(type(gaps) is list and bool(gaps)
                      and all(type(gap) is str and bool(gap.strip()) for gap in gaps)
                      and len(gaps) == len(set(gaps)), 'MODEL_NOTES_GAPS')
            seen.add(note['id'])
    r.require(install.get('revision') == r.REVISION and install.get('rule_pack') == r.PACK
              and install.get('admission') == 'engineering_only' and install.get('production_admission') is False,
              'METHOD_IDENTITY')
    old_model_ref = deepcopy(r.ORIGINAL_SCOPES['original_model_scope'])
    old_real_ref = deepcopy(r.ORIGINAL_SCOPES['original_regression_scope'])
    old_models, old_real = r.document(r.read_ref(old_model_ref)), r.document(r.read_ref(old_real_ref))
    r.require(all(s['workspace'] in install['engineering_workspaces'] for s in (old_models, old_real)), 'WORKSPACE_NOT_ADMITTED')
    method_path, method_body = HOME / 'candidate-install.json', r.encoded(install)
    method_ref = future_ref(method_path, method_body)
    models, real = replace_method(old_models, method_ref), replace_method(old_real, method_ref)
    targeted_models = deepcopy(models)
    targeted_models.update(projects=groups, expected_case_count=sum(len(p['model_cases']) for p in groups),
                           model_material_ref=deepcopy(material_reference))
    scope_values = {'targeted-models': targeted_models, 'targeted': real, 'models': models, 'regression': deepcopy(real)}
    scope_refs = {}
    for phase in r.PHASES:
        path, body = HOME / phase / 'evaluation-scope.json', r.encoded(scope_values[phase])
        scope_refs[phase] = future_ref(path, body); staged.append((path, body))
    baselines = {name: r.ref(ROOT / BASELINE_HOME / ('reference-' + name + '.json'))
                 for name in ('breakableflask', 'dvna')}
    r.require({p['name'] for p in real['projects']} == set(baselines), 'BASELINE_PROJECT_SET')
    plan = {'schema': 'd141-targeted-regression-plan/1', 'version': r.VERSION,
            'revision': r.REVISION, 'rule_pack': r.PACK, 'budget': deepcopy(r.BUDGET),
            'scopes': scope_refs, 'target_case_ids': list(r.TARGET_CASE_IDS),
            'original_model_scope': old_model_ref, 'original_regression_scope': old_real_ref,
            'baseline_reports': baselines, 'method_ref': method_ref,
            'model_material_ref': deepcopy(material_reference)}
    if notes_ref is not None:
        plan['model_condition_notes_ref'] = deepcopy(notes_ref)
    staged += [(method_path, method_body), (HOME / 'phase-plan.json', r.encoded(plan))]
    # 元数据输出与全部源码一起预检，已有目标/非目录祖先绝不覆盖。
    for path, _ in staged:
        ordinary(path)
        r.require(not path.exists() and not any(p.exists() and not p.is_dir()
                  for p in path.parents if p.is_relative_to(HOME)), 'PREPARATION_OUTPUT_EXISTS')
    return plan, staged


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--materials', required=True)
    parser.add_argument('--materials-sha256', required=True)
    args = parser.parse_args()
    path = ordinary(Path(args.materials)).resolve()
    reference = r.ref(path)
    r.require(reference['sha256'] == args.materials_sha256, 'MATERIAL_APPROVAL')
    # 实际入口必须读取同一份E交接目录的notes；无文件不以空列表自动放行。
    notes_ref = r.ref(path.parent / 'native-expectation-notes.json')
    r.read_ref(notes_ref)
    install, _, _, _ = load(ROOT, r.REVISION)
    plan, staged = documents(path, reference, install, notes_ref=notes_ref)
    for path, body in staged:
        path.parent.mkdir(parents=True, exist_ok=True)
        r.put(path, body)
    r.validate_plan(plan)
    print(r.encoded({'plan': r.ref(HOME / 'phase-plan.json'), 'targeted_case_count':
        sum(len(p['model_cases']) for p in r.document(r.read_ref(plan['scopes']['targeted-models']))['projects']),
        'target_starts': 0, 'model_calls': 0}).decode('utf-8'))


if __name__ == '__main__':
    main()
