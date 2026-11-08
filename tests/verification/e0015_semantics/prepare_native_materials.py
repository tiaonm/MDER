"""只封装原创源码字节和作者预期；不解析或执行JS/Python资料。"""
from hashlib import sha256
import json
from pathlib import Path


def build(root):
    groups, notes, ids = [], [], set()
    purposes = {'candidate': 'positive', 'normal_negative': 'normal', 'gap_control': 'unsupported_guard'}
    for language, indexes in (
            ('python', ('python-cases.json',)),
            ('javascript', ('router-shapes-cases.json', 'possible-receiver-cases.json'))):
        base = root / 'materials' / language
        source_paths, cases = set(), []
        for index in indexes:
            for row in json.loads((base / index).read_text('utf-8')):
                if row['case_id'] in ids:
                    raise ValueError('duplicate_author_case')
                ids.add(row['case_id'])
                for name in row['files']:
                    path = Path(name)
                    if path.is_absolute() or '..' in path.parts or not (base / path).resolve().is_relative_to(base.resolve()):
                        raise ValueError('author_source_path_escape')
                    source_paths.add(name)
                purpose = purposes[row['expectation']]
                case = {'id': row['case_id'], 'path': row['path'], 'mechanism': row['mechanism'],
                        'start_line': row['lines'][0], 'end_line': row['lines'][1],
                        'candidate_expected': purpose == 'positive', 'purpose': purpose,
                        'rule_id': row['rule_id'], 'case_files': row['files']}
                for key in ('requires_model_target', 'forbidden_model_target'):
                    if key in row:
                        case[key] = row[key]
                # 复用M已批准的e0013材料接口，不暗加wire键。新条件缺口另作作者说明。
                if 'required_gaps' in row:
                    notes.append({'id': row['case_id'], 'required_gaps': row['required_gaps'],
                                  'not_a_comparator_change': True})
                cases.append(case)
        files = []
        for name in sorted(source_paths):
            raw = (base / name).read_bytes()
            files.append({'path': name, 'language': language, 'content': raw.decode('utf-8'),
                          'bytes': len(raw), 'sha256': sha256(raw).hexdigest()})
        if len(files) > 32 or sum(row['bytes'] for row in files) > 1048576:
            raise ValueError('author_materials_original_budget_exceeded')
        groups.append({'name': language, 'files': files, 'cases': cases})
    return ({'schema': 'e0013-native-materials/1', 'author_owned': True,
             'source_execution': False, 'native_executed': False,
             'not_independent_holdout': True, 'groups': groups}, notes)


def main():
    root = Path(__file__).resolve().parent
    material, notes = build(root)
    for name, document in (('native-materials.json', material),
                           ('native-expectation-notes.json', notes)):
        with (root / name).open('x', encoding='utf-8', newline='\n') as handle:
            json.dump(document, handle, ensure_ascii=False, indent=2)
            handle.write('\n')
    print(json.dumps({g['name']: {'files': len(g['files']), 'cases': len(g['cases']),
                     'bytes': sum(f['bytes'] for f in g['files'])} for g in material['groups']}))


if __name__ == '__main__':
    main()
