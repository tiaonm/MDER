# 具名D29防御校准修订生成工具；有写入副作用，本轮只读并注释，不生成或改动任何校准输入。
"""Freeze two defensive calibration revisions; old files and oracles unchanged."""
from copy import deepcopy
import json
from pathlib import Path
from product_console.security.calibration_datasets import load,read_source,FOLDER
from product_console.security import contracts as c

ROOT=Path(__file__).resolve().parents[1]


# 从已核父数据集深拷贝，新增子修订和来源绑定，原文件／标签／历史成绩不覆盖。
def main():
    base=ROOT/FOLDER;output={}
    for parent_id,child_id,filename in (
        ('sast-baseline-v1','sast-repair-revision-v1','sast-repair.json'),
        ('sca-django-cve-2023-36053','sca-django-repair-revision-v1','sca-repair.json')):
        parent=load(ROOT,parent_id);value=deepcopy(parent);value.pop('sha256');value['id']=child_id
        value['name']='修复关系校准 · '+('关闭调试声明' if value['engine']=='semgrep-ce' else '单公告声明版本调整')
        changed='models/settings_positive.py' if value['engine']=='semgrep-ce' else 'affected/requirements.txt'
        entry=next(x for x in value['source_files'] if x['path']==changed)
        raw=read_source(ROOT,parent,entry)
        revised=(raw.replace(b'# ruleid: PY.DJANGO.DEBUG-001',b'# ok: PY.DJANGO.DEBUG-001').replace(b'DEBUG = True',b'DEBUG = False')
                 if value['engine']=='semgrep-ce' else raw.replace(b'Django==4.1.7',b'Django==4.1.10'))
        # 指定变更未真实发生就拒绝冻结，不允许仅换修订ID宣称已修复。
        if raw==revised:raise ValueError('FROZEN_EDIT_NOT_APPLIED')
        target=base/'revisions'/('d29-settings.py' if value['engine']=='semgrep-ce' else 'd29-affected-requirements.txt')
        target.parent.mkdir(parents=True,exist_ok=True)
        # 独占创建修订源码；已有同名产物时失败，不覆盖冻结原件。
        with target.open('xb') as stream:stream.write(revised)
        entry.update(bytes=len(revised),sha256=c.digest(revised))
        value['file_origins'][changed]={'local_path':target.relative_to(ROOT).as_posix(),'origin':'D29 defensive calibration revision',
                                      'parent_dataset':parent_id,'parent_sha256':parent['sha256']}
        # 只更新受本次改动影响的具名预期及来源摘要，不把其他历史漏项改成通过。
        for case in value['cases']:
            if case['path']==changed:
                if value['engine']=='semgrep-ce' and case['rule_ids']==['PY.DJANGO.DEBUG-001']:
                    case['expected']=False
                    case['expected_source']={'kind':'pre-run-revision-annotation','line':5,'file_sha256':entry['sha256']}
                    case['reason']='本独立修订关闭调试声明；只验证具名模式不再出现，不证明部署。'
                elif value['engine']=='osv-scanner':
                    case['package']['version']='4.1.10';case['expected']=False
                    case['reason']='只对原CVE的历史修复边界；其他公告不在本单元分母。'
                elif value['engine']=='semgrep-ce':
                    case['expected_source']['file_sha256']=entry['sha256']
        parent_file=base/('sast.json' if value['engine']=='semgrep-ce' else 'sca.json')
        value['reference_files'].append({'path':parent_file.relative_to(ROOT).as_posix(),'bytes':parent_file.stat().st_size,'sha256':parent['sha256']})
        # 显式记录父数据集和变更关系，这些工程修订不代表客户部署已修复。
        value['selection']={'kind':'defensive-revision','parent_dataset_id':parent_id,'parent_dataset_sha256':parent['sha256'],
            'changed_path':changed,'change':'DEBUG True to False' if value['engine']=='semgrep-ce' else 'Django 4.1.7 to 4.1.10 for the named historical CVE',
            'original_labels_and_sources_unchanged':True}
        value['limitations'].append('D29修复关联工程校准；不是客户修复或部署证明，不改变D28的5漏项和原成绩。')
        data=c.encoded(value)
        with (base/filename).open('xb') as stream:stream.write(data)
        output[child_id]={'filename':filename,'sha256':c.digest(data)}
    print(json.dumps(output,indent=2))


if __name__=='__main__':main()
