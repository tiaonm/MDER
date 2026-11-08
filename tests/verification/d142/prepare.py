"""D142五阶段材料准备：复用已验资料校验器，所有输入预检后才CreateNew。"""
import argparse
from copy import deepcopy
import hashlib
import importlib.util
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
for _part in ('', 'src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / _part))
from verification.d142 import entry

r, _ = entry.runtime(ROOT)
HOME = r.HOME
HELPERS = {
    'prepare': ('tests/verification/d141/prepare.py', 'd2b61acbebe78f9ce559b86d4783d8546d8942a6cddc99c3e54e3371a0918d30'),
    'freeze': ('tests/verification/d141/freeze.py', 'd73c8f5b221d84bed4dd7c03eb41df3774bf6b0e6c5f576bb0b4181041e8a3c7')}
METHOD_ROLES = {'targeted': 'primary', 'mechanisms': 'primary', 'regression': 'primary',
                'compatibility': 'compat14', 'models': 'compat13'}


def helper(name):
    relative, expected = HELPERS[name]
    path = r.location(relative)
    raw = path.read_bytes()
    entry.require(hashlib.sha256(raw).hexdigest() == expected, 'FROZEN_HELPER_CHANGED:' + name)
    spec = importlib.util.spec_from_file_location('_d142_frozen_helper_' + name, path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(raw, str(path), 'exec'), module.__dict__)
    module.ROOT, module.HOME, module.r = ROOT, HOME, r
    return module


def future_ref(path, raw):
    return {'path': Path(path).relative_to(ROOT).as_posix(), 'bytes': len(raw),
            'sha256': hashlib.sha256(raw).hexdigest()}


def methods():
    # 登记和三份实际安装文档由root生成；这里不能另写占位版本或覆盖它们。
    return {name: r.ref(HOME / name / 'candidate-install.json') for name in ('primary', 'compat14', 'compat13')}


def _method_documents(method_refs, originals):
    entry.require(type(method_refs) is dict and set(method_refs) == {'primary', 'compat14', 'compat13'}, 'METHOD_SET')
    docs = {}
    for phase, role in METHOD_ROLES.items():
        expected = HOME / role / 'candidate-install.json'
        identity = method_refs[role]
        entry.require(r.location(identity['path']).resolve() == expected.resolve(), 'METHOD_LOCATION')
        install = r.document(r.read_ref(identity))
        revision, pack = entry.PHASE_METHODS[phase]
        entry.require(install.get('revision') == revision and install.get('rule_pack') == pack
                      and install.get('admission') == 'engineering_only'
                      and install.get('production_admission') is False, 'METHOD_IDENTITY')
        entry.require(all(scope['workspace'] in install['engineering_workspaces'] for scope in originals.values()),
                      'METHOD_WORKSPACE')
        docs[role] = install
    return docs


def documents(material_path, material_reference, method_refs, notes_ref=None):
    """纯准备接口：返回全部计划字节，不写源码或元数据，不调用分析/模型。"""
    parent = r.document(r.read_ref(entry.PARENT_BINDING))
    original_refs = deepcopy(entry.ORIGINAL_SCOPES)
    originals = {phase: r.document(r.read_ref(identity)) for phase, identity in original_refs.items()}
    _method_documents(method_refs, originals)
    old = helper('prepare')
    groups, supplied = old.inspect_materials(material_path, material_reference)
    # 复用旧校验，不复用旧物理阶段名；字节原封不动映射到新mechanisms目录。
    staged, remapped = [], {}
    old_source_root = HOME / 'targeted-models/sources'
    for path, raw in supplied:
        target = HOME / 'mechanisms/sources' / path.relative_to(old_source_root)
        remapped[path.relative_to(ROOT).as_posix()] = future_ref(target, raw)
        staged.append((target, raw))
    for group in groups:
        group['name'] = group['name'].replace('e0014-', 'e0015-', 1)
        for item in group['files']:
            item['source_ref'] = remapped[item['source_ref']['path']]
    notes = next(row for row in parent['inputs'] if row['path'] == 'runtime/d141/phase-plan.json')
    old_plan = r.document(r.read_ref(notes))
    compatibility_notes = deepcopy(old_plan['model_condition_notes_ref'])
    r.read_ref(compatibility_notes)
    if notes_ref is not None:
        material_home = r.ordinary(Path(material_path)).resolve().parent
        entry.require(r.location(notes_ref['path']).resolve() == material_home / 'native-expectation-notes.json',
                      'NEW_NOTES_LOCATION')
        data = r.document(r.read_ref(notes_ref))
        case_ids, seen = {case['id'] for group in groups for case in group['model_cases']}, set()
        entry.require(type(data) is list, 'NEW_NOTES_DOCUMENT')
        for note in data:
            entry.require(type(note) is dict and type(note.get('id')) is str and note['id'] in case_ids
                          and note['id'] not in seen and note.get('not_a_comparator_change') is True,
                          'NEW_NOTES_IDENTITY')
            gaps = note.get('required_gaps')
            entry.require(type(gaps) is list and bool(gaps)
                          and all(type(code) is str and bool(code.strip()) for code in gaps)
                          and len(gaps) == len(set(gaps)), 'NEW_NOTES_GAPS')
            seen.add(note['id'])
    values = {}
    for phase in ('targeted', 'compatibility', 'models', 'regression'):
        value = deepcopy(originals[phase])
        value.update(budget=deepcopy(entry.BUDGET), primary_revision=entry.PHASE_METHODS[phase][0],
                     method_ref=deepcopy(method_refs[METHOD_ROLES[phase]]))
        values[phase] = value
    entry.require(r.encoded(values['targeted']) == r.encoded(values['regression']), 'REAL_SCOPE_NOT_IDENTICAL')
    value = deepcopy(values['models'])
    value.update(projects=groups, expected_case_count=sum(len(g['model_cases']) for g in groups),
                 model_material_ref=deepcopy(material_reference), primary_revision=entry.REVISION,
                 method_ref=deepcopy(method_refs['primary']))
    values['mechanisms'] = value
    scope_refs = {}
    for phase in entry.PHASES:
        path, raw = HOME / phase / 'evaluation-scope.json', r.encoded(values[phase])
        scope_refs[phase] = future_ref(path, raw); staged.append((path, raw))
    # 原scope逐字保持；独立Job边界/原case→原组映射另作冻结派生输入。
    isolation, case_scopes = entry.isolation_documents(r, values, scope_refs)
    staged.extend(case_scopes)
    isolation_path, isolation_raw = HOME / 'case-isolation-plan.json', r.encoded(isolation)
    staged.append((isolation_path, isolation_raw))
    baseline_home = ROOT / 'runtime/d141/phase-state' / entry.PARENT_BINDING['sha256'] / 'targeted'
    baselines = {name: r.ref(baseline_home / ('reference-' + name + '.json'))
                 for name in ('breakableflask', 'dvna')}
    entry.require({p['name'] for p in values['targeted']['projects']} == set(baselines), 'BASELINE_PROJECTS')
    plan = {'schema': 'd142-targeted-regression-plan/1', 'version': entry.VERSION, 'revision': entry.REVISION,
            'rule_pack': entry.PACK, 'budget': deepcopy(entry.BUDGET), 'scopes': scope_refs,
            'original_scopes': original_refs, 'target_case_ids': list(r.TARGET_CASE_IDS),
            'baseline_reports': baselines, 'compatibility_condition_notes_ref': compatibility_notes,
            'method_refs': deepcopy(method_refs), 'model_material_ref': deepcopy(material_reference),
            'case_isolation_ref': future_ref(isolation_path, isolation_raw)}
    if notes_ref is not None:
        plan['mechanism_condition_notes_ref'] = deepcopy(notes_ref)
    staged.append((HOME / 'phase-plan.json', r.encoded(plan)))
    seen = set()
    for path, _raw in staged:
        path = r.ordinary(path)
        key = path.relative_to(HOME).as_posix().casefold()
        entry.require(key not in seen and not any(key.startswith(p + '/') or p.startswith(key + '/') for p in seen),
                      'PREPARATION_PATH_COLLISION')
        entry.require(not path.exists() and not any(p.exists() and not p.is_dir()
                      for p in path.parents if p.is_relative_to(HOME)), 'PREPARATION_OUTPUT_EXISTS')
        seen.add(key)
    return plan, staged


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--materials', required=True)
    parser.add_argument('--materials-sha256', required=True)
    args = parser.parse_args()
    path = r.ordinary(Path(args.materials)).resolve(); identity = r.ref(path)
    entry.require(identity['sha256'] == args.materials_sha256, 'MATERIAL_APPROVAL')
    optional = path.parent / 'native-expectation-notes.json'
    plan, staged = documents(path, identity, methods(), r.ref(optional) if optional.exists() else None)
    for path, raw in staged:
        r.put(path, raw)
    r.validate_plan(plan)
    print(r.encoded({'plan': r.ref(HOME / 'phase-plan.json'), 'source_execution': False,
                     'target_starts': 0, 'model_calls': 0}).decode('utf-8'))


if __name__ == '__main__':
    main()
