"""Freeze the actually exercised rc5 source/assets without replacing earlier baselines."""
from datetime import datetime,timezone
import json
from pathlib import Path
import re
from product_console import __version__
from product_console.security.http_versions import recipe
from tools.run_d31_authorized import ROOT,save,sha_file,require

EVIDENCE=ROOT/'runtime/d31/acceptance/stage8b-20261030-185416-89364469'
RECORD='实施记录/D31_阶段8B授权验收_20261030.md'

def main():
    result=json.loads((EVIDENCE/'final-02/result.json').read_bytes())
    require(result['version']==__version__ and result['workflow_passed'],'LIVE_NOT_COMPLETE')
    for relative in ('DEVELOPMENT.md','规划/路线.md'):
        path=ROOT/relative;save(EVIDENCE/'before/current-trackers'/relative,path.read_bytes())
        content=path.read_text('utf-8')
        if relative=='DEVELOPMENT.md':
            lines=content.splitlines()
            for i,line in enumerate(lines):
                if line.startswith('1.1 规则：'):
                    lines[i]='1.1 规则：先读[产品目标](开发指南/01_产品目标与能力主线.md)、[路线](规划/路线.md)和本轮选择；近期按用户已批[D23安全重构](框架设计/安全检测重构_阶段1.md)，[D31阶段8B授权验收](实施记录/D31_阶段8B授权验收_20261030.md)当前0.21.0rc5：255组件/6投影/20接线通过，正常、实际运行中取消、7任务重启与3447旧原件保持已核；固定正例三项中10021未报告，方法效果未全通过，不确认阴性。只做隔离响应头材料，目标未启动；下一项先定材料/方法缺口再议8C，不能自动部署或沿用本轮授权。旧5漏项/16.7%与实际准确率未知保留；质量开发暂缓，长期范围不删。'
            content='\n'.join(lines)+'\n';require(len(content.splitlines())<=60,'DEVELOPMENT_LINE_LIMIT')
        else:
            replacements={
                '| 当前检查点 |':'| 当前检查点 | [D31阶段8B授权验收](../实施记录/D31_阶段8B授权验收_20261030.md)：当前0.21.0rc5，255组件、6投影及20接线用例通过；固定正/正常材料、双消息证据定位、运行中取消、7任务/5材料正常重启回读及3447旧原件保持已核。三项头部正例实际2候选，10021未报告；仅有限接线通过，方法效果未全通过。目标未启动，没有目标请求；旧结果/5漏项/16.7%及实际准确率未知保留，最后完整发布归档仍0.14.0rc1。下一项先定10021材料/方法边界再议8C；质量开发暂缓。 |',
                '| 判定条件 |':'| 判定条件 | 本批用户具名授权仅覆盖8B验收及必要准备/构建/平台启停，不延伸8C。当前具名运行原件和JUnit分别证明接线与方法效果，不能把10021未报写成正常或全通过；空正文/CSP策略/Cookie身份损失保留。新recipe回执、失败运行、旧基线与结果只增不改；数据库恢复/独立抓包/目标部署未验，保留限制。 |'}
            content='\n'.join(next((value for key,value in replacements.items() if line.startswith(key)),line)
                              for line in content.splitlines())+'\n'
            content+='\nD31本次授权验收补记（2026-10-30）：用户主动人日未知，不补0；机器执行/浏览器等待另见[具名记录](../实施记录/D31_阶段8B授权验收_20261030.md)，不折算人日。rc1未运行交付记录保留为历史。\n'
        path.write_text(content,'utf-8')
    paths=set()
    for pattern in ('product_console/**/*.py','product_console/static/*','frontend/src/**/*','verification/test_d31*'):
        for path in ROOT.glob(pattern):
            if path.is_file():paths.add(path.relative_to(ROOT).as_posix())
    for name in ('frontend/build.mjs','frontend/build-meta.json','tools/security_stage8.ps1',
                 'tools/run_d31_authorized.py','tools/d31_http_acceptance.py','tools/finalize_d31_acceptance.py',
                 'tools/freeze_d31_acceptance.py','DEVELOPMENT.md','规划/路线.md',RECORD):paths.add(name)
    for path in (ROOT/'calibration/http-headers-v1').iterdir():
        if path.is_file():paths.add(path.relative_to(ROOT).as_posix())
    # The worker is JavaScript, so it is intentionally included separately.
    paths.add('product_console/security/http_worker.mjs')
    items=[{'path':p,'bytes':(ROOT/p).stat().st_size,'sha256':sha_file(ROOT/p)} for p in sorted(paths)]
    data={'schema':'d31-verified-source-baseline/v1','version':__version__,
          'frozen_utc':datetime.now(timezone.utc).isoformat(),'recipe':recipe(ROOT),
          'evidence':EVIDENCE.relative_to(ROOT).as_posix(),'actual_workflow':result,
          'method_fully_passed':False,'not_reported_fact':'10021','full_release_archive':False,
          'files':items}
    target=ROOT/'实施记录/D31_rc5_源码基线_20261030.json';save(target,data)
    ids=set(re.findall(r'ht-[0-9a-f]{32}',(ROOT/RECORD).read_text('utf-8')))
    actual={t['id'] for t in json.loads((EVIDENCE/'final-02/http-tasks.json').read_bytes())}
    require(ids<=actual,'DOCUMENT_TASK_ID_NOT_REAL')
    require(all(sha_file(ROOT/x['path'])==x['sha256'] for x in items),'BASELINE_CHANGED')
    print(json.dumps({'baseline':str(target),'files':len(items),'task_ids_verified':len(ids),
                      'method_fully_passed':False,'old_releases_untouched':True},ensure_ascii=False))

if __name__=='__main__':main()
