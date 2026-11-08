# 从留存观察独立重建D29对比，不调用平台比较器；本轮不执行或写入其核对回执。
"""Independent reconstruction from saved observations; no platform comparator."""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]


# 读取调用者已选定本批目录中的JSON原件，不从报告显示文字反推事实。
def load(path):return json.loads(path.read_bytes())
# 直接核字节摘要，比较报告的结果绑定不能只按文件名相信。
def sha(raw):return hashlib.sha256(raw).hexdigest()


# 仅允许D29验收目录，分别核旧／新结果绑定后重建仍观察到或不再观察到；不把消失定为已修复。
def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--folder',type=Path,required=True);args=parser.parse_args();folder=args.folder.resolve()
    if not folder.is_relative_to(ROOT/'runtime/d29/acceptance'):raise ValueError('FOLDER_SCOPE')
    receipts=[]
    for pair in load(folder/'api/result.json')['pairs']:
        report=load(folder/'api'/pair['dataset_id']/'comparison.json')
        sides={}
        for name in ('base','target'):
            identity=report[name];task=ROOT/'runtime/security/v1/tasks'/identity['task_id']
            request=load(task/'request.json');raw=(task/'result.json').read_bytes();assert sha(raw)==identity['result_sha256']
            normalized=json.loads(raw);sides[name]=(request,normalized)
        old=sides['base'][1]['observations'];new=sides['target'][1]['observations'];counts=Counter();matched=set()
        # 按旧观察逐条找新侧对应项：源码方法核规则、路径、范围及片段，依赖方法核公告与组件身份。
        for index,row in enumerate(old):
            if report['base']['identity']['engine']=='semgrep-ce':
                candidates=[(i,n) for i,n in enumerate(new) if n['rule_id']==row['rule_id'] and n['source']['path']==row['source']['path']
                            and (n['start']['line'],n['start']['col'],n['end']['line'],n['end']['col'])==(row['start']['line'],row['start']['col'],row['end']['line'],row['end']['col'])]
                if candidates:
                    fragments=[]
                    for key,obs in (('base',row),('target',candidates[0][1])):
                        request=sides[key][0];binding=request['snapshot']
                        path=ROOT/'runtime/security/v1/workspaces'/request['workspace']/'uploads'/binding['upload_id']/'source'/obs['source']['path']
                        raw=path.read_bytes();assert sha(raw)==obs['source']['sha256']
                        lines=raw.decode('utf-8').splitlines();fragments.append(lines[obs['start']['line']-1:obs['end']['line']])
                    assert fragments[0]==fragments[1]
            else:
                candidates=[(i,n) for i,n in enumerate(new) if n['id']==row['id'] and n['source']['path']==row['source']['path']
                            and all(n['package'][key]==row['package'][key] for key in ('name','ecosystem'))]
                packages=sides['target'][1]['packages']
                assert any(p['source']['path']==row['source']['path'] and all(p[key]==row['package'][key] for key in ('name','ecosystem')) for p in packages)
            # 匹配不能多义；多个候选时拒绝，不能任挑一条制造稳定关联。
            assert len(candidates)<=1
            state='still_observed' if candidates else 'not_observed';counts[state]+=1;matched.update(i for i,_ in candidates)
            projected=next(item for item in report['delta']['rows'] if item['base'] and item['base']['result_ref']['pointer']=='/observations/'+str(index))
            assert projected['status']==state
        # 这是具名固定修订的无新增候选预期，不是适用于任意修复版本的通用假设。
        assert len(matched)==len(new) # this fixed revision introduces no candidates
        expected={name:counts[name] for name in ('still_observed','not_observed','newly_observed','incomparable')}
        assert expected==report['delta']['counts'];assert report['fixed_confirmed'] is False
        receipts.append({'dataset_id':pair['dataset_id'],'old_observations':len(old),'new_observations':len(new),'counts':expected,'passed':True})
    # 失败新运行没有有效结果，必须不可比较，不能计成旧问题已消失。
    failed=load(folder/'failed-comparison/report.json')
    assert failed['target']['status']=='failed' and failed['target']['result_sha256'] is None
    assert failed['delta']['focus']['status']=='incomparable' and failed['delta']['counts']['not_observed']==0
    result={'schema':'d29-independent-comparison-check/v1','passed':True,'platform_comparator_called':False,'pairs':receipts,'failed_run_not_zero':True}
    # 独占新增核对文件，不修改原比较报告、观察或历史失败。
    with (folder/'independent-comparison-check.json').open('x',encoding='utf-8') as stream:json.dump(result,stream,indent=2)
    print(json.dumps(result));return 0


if __name__=='__main__':raise SystemExit(main())
