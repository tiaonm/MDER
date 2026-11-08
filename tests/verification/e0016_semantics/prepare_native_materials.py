"""只封装本轮原创源码/辅助XML及作者预期，不解析或执行目标项目。"""
from hashlib import sha256
import json
from pathlib import Path


def build(root):
    groups, ids = [], set()
    purposes = {'candidate': 'positive', 'normal_negative': 'normal', 'gap_control': 'unsupported_guard'}
    for language, indexes in (
            ('python', ('python-cases.json', 'dispatch-cases.json')),
            ('javascript', ('capture-cases.json', 'value-cases.json'))):
        base = root / 'materials' / language
        sources, contexts, cases = set(), {}, []

        def safe(name):
            path = Path(name)
            if path.is_absolute() or '..' in path.parts or not (base / path).resolve().is_relative_to(base.resolve()):
                raise ValueError('author_material_path_escape')
            return base / path

        for name in indexes:
            for row in json.loads(safe(name).read_text('utf-8')):
                if row['case_id'] in ids:
                    raise ValueError('duplicate_author_case')
                ids.add(row['case_id'])
                for path in row['files']:
                    safe(path)
                    sources.add(path)
                purpose = purposes[row['expectation']]
                case = {'id': row['case_id'], 'path': row['path'], 'mechanism': row['mechanism'],
                        'start_line': row['lines'][0], 'end_line': row['lines'][1], 'purpose': purpose,
                        'candidate_expected': purpose == 'positive', 'rule_id': row['rule_id'],
                        'case_files': row['files'], 'case_context_files': row.get('case_context_files', [])}
                for key in ('requires_model_target', 'forbidden_model_target'):
                    if key in row:
                        case[key] = row[key]
                for path in row.get('context_files', []):
                    raw = safe(path).read_bytes()
                    logical = row['context_logical_paths'][path]
                    entry = {'path': path, 'logical_path': logical, 'role': 'xml_static_context',
                             'content': raw.decode('utf-8'), 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}
                    if path in contexts and contexts[path] != entry:
                        raise ValueError('conflicting_context_original')
                    contexts[path] = entry
                if set(case['case_context_files']) - contexts.keys():
                    raise ValueError('missing_case_context')
                cases.append(case)
        files = []
        for name in sorted(sources):
            raw = safe(name).read_bytes()
            files.append({'path': name, 'language': language, 'content': raw.decode('utf-8'),
                          'bytes': len(raw), 'sha256': sha256(raw).hexdigest()})
        if len(files) > 32 or sum(f['bytes'] for f in files) > 1048576:
            raise ValueError('original_language_material_limit')
        groups.append({'name': language, 'files': files,
                       'context_files': sorted(contexts.values(), key=lambda row: row['path']), 'cases': cases})
    return {'schema': 'e0016-native-materials/1', 'author_owned': True, 'source_execution': False,
            'native_executed': False, 'not_independent_holdout': True,
            'case_isolation': 'each_case_files_and_case_context_files_is_a_separate_job', 'groups': groups}


def main():
    root = Path(__file__).resolve().parent
    material = build(root)
    with (root / 'native-materials.json').open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(material, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    with (root / 'native-expectation-notes.json').open('x', encoding='utf-8', newline='\n') as handle:
        json.dump([], handle)
        handle.write('\n')
    print(json.dumps({group['name']: {'sources': len(group['files']), 'contexts': len(group['context_files']),
        'cases': len(group['cases']), 'bytes': sum(row['bytes'] for row in group['files'])}
        for group in material['groups']}, ensure_ascii=False))


if __name__ == '__main__':
    main()
