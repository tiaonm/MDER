# 保守比较两份不可变运行：仍观察、未再观察、新观察和不可比不是自动修复结论。
"""Conservative correspondence between two immutable runs, never a fix verdict."""
from collections import Counter
from copy import deepcopy
from difflib import SequenceMatcher
from .calibrations import error_paths

STATUSES=('still_observed','not_observed','newly_observed','incomparable')
LABELS={'still_observed':'仍观察到','not_observed':'未再观察到','newly_observed':'新观察到','incomparable':'无法比较'}


def reference(row):
    return {key:deepcopy(row.get(key)) for key in ('id','issue_id','task_id','code','component','source','start','end','basis','result_ref','raw_ref')}


# 必需引擎／适配器／规则身份缺失也算不可比，不能把两个未知值当相同方法。
def basis_changes(left,right):
    required=['engine','engine_version','adapter_version']
    if left.get('engine')=='semgrep-ce':required += ['rule_pack','rule_pack_sha256','image_id','execution_profile']
    elif left.get('engine')=='osv-scanner':required += ['tool_sha256']
    else:return [{'field':'engine','base':left.get('engine'),'target':right.get('engine'),'reason':'未登记比较方法'}]
    keys=set(required)|{'manifest_digest','config_digest','identity_policy'}
    return [{'field':key,'base':left.get(key),'target':right.get(key),
             'reason':'身份未记录' if key in required and (left.get(key) is None or right.get(key) is None) else '版本/身份不同'}
            for key in sorted(keys) if left.get(key)!=right.get(key) or key in required and (left.get(key) is None or right.get(key) is None)]


# 要求可用正常结果、真实退出和实际纳入来源；文件删除、未扫描或组件未提取都不能当修复。
def coverage(side,path,component=None):
    run=side['run'];selected={entry['path'] for entry in side['request']['specification']['inputs']}
    if not run.get('usable'):return '此运行没有可用正常结果，失败/取消/原件未核实不等于零。'
    if not run.get('exit_confirmed') or run.get('cleanup_state')!='released_evidence_retained':return '执行退出或资源责任尚未闭合。'
    if path not in {entry['path'] for entry in side['snapshot']['files']} or path not in selected:
        return '文件未纳入此运行的输入；删除、改名或排除不等于修复。'
    if run['engine']=='semgrep-ce':
        bad,unknown=error_paths(run.get('tool_errors',[]))
        if path in run.get('unscanned_files',[]) or path in bad or unknown or side.get('raw',{}).get('skipped_rules'):
            return '此文件未完整解析、规则跳过或工具事项作用域未知。'
    elif component is not None:
        packages=side.get('normalized',{}).get('packages',[])
        if not any(row.get('source',{}).get('path')==path and package_key(row)==package_key(component) and row.get('version') for row in packages):
            return '新旧对应组件未实际提取；组件缺失或删除不能当作该公告修复。'
        if run.get('denominators',{}).get('unresolved_output_packages',0):
            return '实际组件版本存在未解析项，无法闭合公告缺失的含义。'
    return None


# PyPI分隔符规范化只用于该生态，不套用到npm组件名。
def package_key(row):
    # PyPI normalizes separators; npm names must not inherit that normalization.
    name=row.get('name','')
    if row.get('ecosystem')=='PyPI':
        import re
        name=re.sub(r'[-_.]+','-',name).lower()
    return row.get('ecosystem'),name


# 修改文件只映射两侧唯一且保持原文的范围；预算外或歧义位置返回无匹配，不猜新行号。
def mapped_span(old,new,row):
    """Only an unchanged, unique source span maps across a modified file."""
    left,right=old.decode('utf-8',errors='strict').splitlines(),new.decode('utf-8',errors='strict').splitlines()
    first,last=row['start']['line'],row['end']['line']
    if not 1<=first<=last<=len(left):return None
    if old==new:return first,last
    if max(len(old),len(new))>512*1024 or max(len(left),len(right))>12000:return None
    fragment=left[first-1:last]
    def occurrences(lines):return sum(lines[i:i+len(fragment)]==fragment for i in range(len(lines)-len(fragment)+1))
    if occurrences(left)!=1 or occurrences(right)!=1:return None
    for block in SequenceMatcher(None,left,right,autojunk=False).get_matching_blocks():
        if block.a<=first-1 and last<=block.a+block.size:
            return first+block.b-block.a,last+block.b-block.a
    return None


# 先核方法身份和覆盖，再以原字节范围／组件关联；重复或已消费候选不强行合并。
# 来源差异、关联候选和公告时点缺口保留；fixed_confirmed始终False，不从候选消失直接确认修复。
def compare_runs(base,target,path_map,focus_id):
    changes=basis_changes(base['run'],target['run'])
    output=[];consumed=set();cache={}
    def data(side,path):
        key=(side['snapshot']['id'],path)
        if key not in cache:cache[key]=side['read_source'](path)
        return cache[key]
    def paths(row):return row['source']['path'],path_map.get(row['source']['path'],row['source']['path'])
    def matching(old,new):
        return old['code']==new['code'] and (base['run']['engine']=='semgrep-ce' or package_key(old['component'])==package_key(new['component']))
    for old in base['rows']:
        old_path,new_path=paths(old)
        candidates=[row for row in target['rows'] if row['source']['path']==new_path and matching(old,row)]
        reason='工具、适配器、规则或环境身份不同/未知，不能沿用旧判定。' if changes else (coverage(base,old_path,old.get('component')) or coverage(target,new_path,old.get('component')))
        matches=[]
        if reason is None:
            try:
                old_bytes,new_bytes=data(base,old_path),data(target,new_path)
                if base['run']['engine']=='osv-scanner':matches=candidates
                else:
                    span=mapped_span(old_bytes,new_bytes,old)
                    if span:
                        matches=[row for row in candidates if (row['start']['line'],row['end']['line'])==span
                                 and row['start']['col']==old['start']['col'] and row['end']['col']==old['end']['col']]
                if len(matches)>1 or any(row['id'] in consumed for row in matches):
                    reason='对应位置/组件不唯一，保留关联候选，不能强并。';matches=[]
                elif candidates and not matches:
                    reason='同文件同规则仍有候选，但代码范围变化或重复，不能只凭行号/规则推断同一问题。'
            except (OSError,ValueError,KeyError,UnicodeError) as exc:
                reason='来源字节或匹配预算未闭合，未用缓存或猜测补全。'
            except Exception as exc:
                from ..store import StoreError
                if not isinstance(exc,StoreError):raise
                reason='来源文件当前无法核实，原结果与历史比较保留。'
        status='incomparable' if reason else 'still_observed' if matches else 'not_observed'
        consumed.update(row['id'] for row in matches)
        output.append({'status':status,'label':LABELS[status],'base':reference(old),'target':[reference(row) for row in matches],
                       'related_target':[reference(row) for row in candidates if row not in matches],
                       'target_path':new_path,'reason':reason or ('相同编号/位置的候选仍被报告，不证明影响相同。' if matches else
                           '对应文件/规则和输入证据足够，但此运行未再报告；没有自动确认修复。')})
    reverse={value:key for key,value in path_map.items()}
    for new in target['rows']:
        if new['id'] in consumed:continue
        new_path=new['source']['path'];old_path=reverse.get(new_path,new_path)
        candidates=[row for row in base['rows'] if row['source']['path']==old_path and matching(row,new)]
        reason='判定身份变化或未知。' if changes else (coverage(base,old_path,new.get('component')) or coverage(target,new_path,new.get('component')))
        if reason is None:
            try:
                data(base,old_path);data(target,new_path)
                if candidates:reason='旧运行有相关候选但位置对应不唯一，不能直接当新问题。'
            except Exception as exc:
                from ..store import StoreError
                if not isinstance(exc,(OSError,ValueError,KeyError,UnicodeError,StoreError)):raise
                reason='对应来源当前无法核实。'
        status='incomparable' if reason else 'newly_observed'
        output.append({'status':status,'label':LABELS[status],'base':None,'target':[reference(new)],'related_target':[],
                       'target_path':new_path,'reason':reason or '只表示本对运行中新报告的候选，不推断由本次改动引入。'})
    counts=Counter(row['status'] for row in output)
    focus=next((row for row in output if row['base'] and row['base']['id']==focus_id),None)
    if focus is None:
        focus={'status':'incomparable','label':LABELS['incomparable'],'reason':'旧原观察或原运行目前无法闭合，未从保存的标签补全。'}
    left={row['path']:row for row in base['snapshot']['files']};right={row['path']:row for row in target['snapshot']['files']}
    gaps=list(dict.fromkeys([*base['run'].get('gaps',[]),*target['run'].get('gaps',[])]))
    if base['run']['engine']=='osv-scanner':gaps.append('公告库不是冻结快照；公告增补/撤回/时点差异可能改变匹配，不仅是源码修订。')
    return {'schema':'security-retest-delta/v1','focus':focus,'rows':output,'counts':{name:counts[name] for name in STATUSES},
            'basis_changes':changes,'source_delta':{'added':sorted(right.keys()-left.keys()),'removed':sorted(left.keys()-right.keys()),
                'modified':sorted(name for name in left.keys()&right.keys() if left[name]['sha256']!=right[name]['sha256'])},
            'gaps':gaps,'base_excluded':deepcopy(base['snapshot']['excluded']),'target_excluded':deepcopy(target['snapshot']['excluded']),
            'fixed_confirmed':False,'notice':'这是两次工具观察的来源绑定比较；处理声明、候选消失与已证实修复不是同一事实。'}
