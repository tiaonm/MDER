"""封装E0017原创作者资料；每组同名包必须在独立Job根，绝不运行资料。"""
from pathlib import Path
from hashlib import sha256
import json
from prepare_real_shape_materials import build


def main():
    base = Path(__file__).resolve().parent
    groups = build(base)
    ids = set()
    for group in groups:
        # 只核原创字节、定位与隔离，不将这些静态材料记为原生验收通过。
        paths = {row['path'] for row in group['files']}
        contexts = {row['path'] for row in group['context_files']}
        if len(paths) != len(group['files']) or len(contexts) != len(group['context_files']):
            raise ValueError('duplicate_original_logical_path')
        if len(paths) > 32 or sum(row['bytes'] for row in group['files']) > 1048576:
            raise ValueError('original_material_limit')
        for row in (*group['files'], *group['context_files']):
            raw = row['content'].encode('utf-8')
            if row['bytes'] != len(raw) or row['sha256'] != sha256(raw).hexdigest():
                raise ValueError('original_material_identity')
        for case in group['cases']:
            if (case['id'] in ids or not set(case['case_files']) <= paths
                    or not set(case['case_context_files']) <= contexts):
                raise ValueError('original_case_mapping')
            ids.add(case['id'])
    body = {'schema': 'e0016-native-materials/1', 'increment': 'E0017',
            'author_owned': True, 'source_execution': False, 'native_executed': False,
            'not_independent_holdout': True,
            'case_isolation': 'each_case_files_and_case_context_files_is_a_separate_job',
            'group_language_field': 'language', 'groups': groups}
    with (base / 'native-materials.json').open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(body, handle, ensure_ascii=False, indent=2, allow_nan=False)
        handle.write('\n')
    notes = [{'id': 'E0017-GROUP-LANGUAGE', 'state': 'M_adapter_coordination_required',
              'detail': 'group.name是独立资料组ID；language显式为python。每例按其所在group建立独立Job，不能跨组按重复逻辑路径合并，也不能给bare namespace逻辑路径添加组前缀。'},
             {'id': 'E0017-AUTHOR-ONLY', 'state': 'native_unexecuted',
              'detail': '12作者例不继承任何旧包或真实目标成绩；unsupported_guard不算正常分母，真实五项/旧兼容/独立留出仍由M复验。'}]
    with (base / 'native-expectation-notes.json').open('x', encoding='utf-8', newline='\n') as handle:
        json.dump(notes, handle, ensure_ascii=False, indent=2)
        handle.write('\n')
    print(json.dumps({'groups': len(groups), 'cases': len(ids), 'native_executed': False}))


if __name__ == '__main__':
    main()
