"""只核D145精确输入和允许源码身份并保存元数据；不执行/复制目标正文。"""
from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
RECORD = Path(__file__).resolve().parent


def ref(path):
    raw = path.read_bytes()
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw),
            'sha256': sha256(raw).hexdigest()}


def checked(row):
    path = ROOT / row['path']
    actual = ref(path)
    if actual != row:
        raise ValueError('fixed_input_identity_changed:' + row['path'])
    return path.read_bytes()


def main():
    destination = RECORD / 'baseline.json'
    if destination.exists():
        raise FileExistsError('baseline_is_immutable')
    inputs = json.loads((ROOT / 'runtime/d145/task-inputs.json').read_text('utf-8'))
    for row in inputs['refs']:
        checked(row)
    transition_path = ROOT / 'runtime/d145/material-use-transition.json'
    transition = json.loads(transition_path.read_text('utf-8'))
    if transition['new_use'] != 'D145:development_regression' or not transition['cannot_claim_unseen_again']:
        raise ValueError('material_use_not_approved')
    scope = json.loads((ROOT / 'runtime/d144/evaluation-scope.json').read_text('utf-8'))
    sources = []
    for project in scope['projects']:
        for file in project['files']:
            checked(file['source_ref'])
            sources.append({'project': project['name'], 'file': file['path'],
                            'source_ref': file['source_ref'], 'data_use': 'development_regression'})
        checked(project['dataset_ref'])
        checked(project['source_identity_ref'])
    if len(sources) != 21:
        raise ValueError('approved_source_count')
    parent_path = ROOT / 'runtime/security/native-engine/v1/compositions/d142-primary-r1/composition-manifest.json'
    parent = json.loads(parent_path.read_text('utf-8'))
    members = []
    for row in parent['files']:
        if row['path'].startswith(('security_engine/', 'engine_protocol/')) and row['path'].endswith('.py'):
            path = parent_path.parent / row['path']
            actual = ref(path)
            if actual['bytes'] != row['bytes'] or actual['sha256'] != row['sha256']:
                raise ValueError('parent_member_changed:' + row['path'])
            members.append(row)
    # 保存维护树原身份仅用于保全；本轮不从这里加载或写入生产算法。
    maintenance = [ref(p) for p in sorted((ROOT / 'src/security_engine').rglob('*.py'))]
    body = {'schema': 'e0016-author-baseline/1', 'working_root': ROOT.as_posix(),
            'task_card': ref(ROOT / '交付文档/引擎窗口/M_D145_E0016_并行修复任务.md'),
            'inputs': inputs['refs'], 'transition': ref(transition_path),
            'parent': ref(parent_path), 'parent_python_members': members,
            'maintenance_read_only': maintenance, 'approved_sources': sources,
            'source_bodies_copied': False, 'source_execution': False,
            'new_independent_materials_read': False}
    with destination.open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(body, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    print(json.dumps({'approved_sources': len(sources), 'parent_python_members': len(members),
                      'maintenance_members': len(maintenance), 'baseline': ref(destination)}, ensure_ascii=False))


if __name__ == '__main__':
    main()
