"""Append a source baseline and reconcile only current tracking pointers."""
from datetime import datetime,timezone
import json
from pathlib import Path
import re
from product_console import __version__
from product_console.security.http_versions import recipe
from tools.run_d31_authorized import ROOT,save,sha_file,require

BASE=ROOT/'runtime/d32/acceptance/10021-20261030-205807-6d4ad026'
RECORD='实施记录/D32_10021修复与授权验收_20261030.md'


def main():
    result=json.loads((BASE/'final-01/result.json').read_bytes())
    require(result['version']==__version__ and result['fixed_facts_passed']==6,'ACCEPTANCE_MISSING')
    root=ROOT/'DEVELOPMENT.md';save(BASE/'before/current-trackers/DEVELOPMENT.md',root.read_bytes())
    lines=root.read_text('utf-8').splitlines()
    for i,line in enumerate(lines):
        if line.startswith('1.1 规则：'):
            lines[i]='1.1 规则：先读[产品目标](开发指南/01_产品目标与能力主线.md)、[路线](规划/路线.md)和本轮选择；近期按用户已批[D23安全重构](框架设计/安全检测重构_阶段1.md)，[D32的10021修复验收](实施记录/D32_10021修复与授权验收_20261030.md)当前0.21.0rc6：固定77规则对空正文直接返回已核，新增有版本的独立头部规则而不伪装ZAP告警；275组件/6投影/36接线断言及原六项事实通过，原件4283个/旧7个HTTP任务保持，新旧12任务重启回读已核。旧预期、10021上游前置条件及旧结果不改；头部判定仅限200和声明完整材料，不推算实际准确率。目标未启动，8C继续等待用户明确决定，本轮授权不延伸；旧5漏项/16.7%与实际准确率未知保留，质量开发暂缓、长期范围不删。'
    text='\n'.join(lines)+'\n';require(len(text.splitlines())<=60,'MANUAL_LINES');root.write_text(text,'utf-8')
    path=ROOT/'规划/路线.md';save(BASE/'before/current-trackers/规划/路线.md',path.read_bytes())
    replacements={
        '| 当前检查点 |':'| 当前检查点 | [D32的10021修复验收](../实施记录/D32_10021修复与授权验收_20261030.md)：当前0.21.0rc6。固定规则空正文分支根因闭合；平台独立HTTP-HEADER-XCTO-001补齐原头部事实，ZAP仍按原前置条件未报10021，生产者/原件分列。275组件、6投影、36接线断言及原六项事实通过；4283旧原件、旧7HTTP任务、非空数据库保持，12任务/10材料正常重启可回读。目标未启动、未进8C；下一项等用户决定，质量开发暂缓。 |',
        '| 判定条件 |':'| 判定条件 | 本次用户只授权10021根因/修复与测试及必要准备/平台启停；不把修复动作改成补造正文、改固定预期或伪造ZAP告警。v1输入保留、v2计划需重新接入确认，旧结果不自动重判；新平台规则只判定声明完整的200响应头，未知完整性不报缺失，其他状态保留不适用。8C/目标部署/新外部项目均未执行，实际项目准确率、恢复演练与独立抓包仍未验证，最后完整发布归档仍0.14.0rc1。 |'}
    value='\n'.join(next((v for k,v in replacements.items() if line.startswith(k)),line) for line in path.read_text('utf-8').splitlines())+'\n'
    value+='\nD32补记（2026-10-30）：[10021具名修复](../实施记录/D32_10021修复与授权验收_20261030.md)已完成；用户主动人日未知，机器命令秒数与等待见独立原件，不折算人日；旧D31未报告事实继续保留。\n'
    path.write_text(value,'utf-8')
    old=json.loads((ROOT/'实施记录/D31_rc5_源码基线_20261030.json').read_bytes())
    paths={x['path'] for x in old['files']}
    paths.update({'product_console/security/http_header_checks.py','product_console/security/adapters/http_materials.py',
        'verification/test_d32_http_headers.py','tools/run_d32_10021.py','tools/d32_rule_origin.py',
        'tools/finalize_d32_10021.py','tools/freeze_d32_10021.py','实施记录/D32_10021修复任务卡.md',RECORD})
    files=[{'path':p,'bytes':(ROOT/p).stat().st_size,'sha256':sha_file(ROOT/p)} for p in sorted(paths)]
    ids=set(re.findall(r'ht-[0-9a-f]{32}',(ROOT/RECORD).read_text('utf-8')))
    actual={x['id'] for x in json.loads((BASE/'final-01/tasks.json').read_bytes())}
    require(ids<=actual,'DOCUMENT_FALSE_TASK_ID')
    value={'schema':'d32-verified-source-baseline/v1','version':__version__,'frozen_utc':datetime.now(timezone.utc).isoformat(),
        'evidence':BASE.relative_to(ROOT).as_posix(),'recipe':recipe(ROOT),'actual_acceptance':result,
        'fixed_expected_facts_unchanged':True,'zap_10021_still_body_gated':True,'first_party_header_rule':'HTTP-HEADER-XCTO-001/1.0.0',
        'target_started':False,'full_release_archive':False,'files':files}
    destination=ROOT/'实施记录/D32_rc6_源码基线_20261030.json';save(destination,value)
    require(all(sha_file(ROOT/x['path'])==x['sha256'] for x in files),'BASELINE_CHANGED')
    print(json.dumps({'baseline':str(destination),'files':len(files),'task_ids_checked':len(ids),
        'workflow_assertions':result['workflow_assertions'],'fixed_facts_passed':result['fixed_facts_passed']},ensure_ascii=False))


if __name__=='__main__':main()
