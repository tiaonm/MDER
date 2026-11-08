# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""One-time update of a new report-only working copy; frozen sources remain unchanged."""
from pathlib import Path
import json
import sys
ROOT=Path(__file__).resolve().parents[3];D=ROOT/'tools/security_delivery_timing'

def change(text,before,after):
    assert text.count(before)==1,before[:100]
    return text.replace(before,after)

p=D/'merge.py';text=p.read_text(encoding='utf-8').replace("VERSION='0.3.0rc1'","VERSION='0.3.1rc1'")
text=change(text,'import zipfile\n','import zipfile\nimport timing\n')
text=change(text,'D8 真实执行来自本批新冻结版本；非原 Kali 隔离验收。','D8执行版保持0.2.0rc2；本次只修订原件展示，没有产生新执行；非原Kali隔离验收。')
text=change(text,"    groups=result['groups'];items=result['d8_items']","    groups=result['groups'];items=result['d8_items'];views={x['analysis_id']:x for x in result['display_views']}\n    need(set(views)=={x['analysis_id'] for x in items},'display_view_set_mismatch')")
text=change(text,"' | [原报告](./original/sources/d8/'+x['analysis_id']+'/report.md) |'","' | [时间与原件](./'+views[x['analysis_id']]['report_path']+') |'")
text=change(text,'每轮登录至重放年龄、TTL、匿名与固定错误口令对照见各原报告。','新版时间页分别列出服务端审计原记录seq/秒数/UTC和客户端计时；两个起点不混用。TTL及正常对照仍以原执行证据为准。')
text=change(text,"'[既有 D6/D7 完整历史汇编（不含本次 D8）]","'[先读阅读指南](./README.txt) · [既有 D6/D7 完整历史汇编（不含本次 D8）]")
text=change(text,"    items=[];sources=[","    items=[];views=[];sources=[")
text=change(text,"                dest='original/sources/d8/'+r['analysis_id']+'/'+n;need(dest not in members,'duplicate_source');members[dest]=archive.read(n);source_members.add(dest)","                dest='original/sources/d8/'+r['analysis_id']+'/'+n;need(dest not in members,'duplicate_source');members[dest]=archive.read(n);source_members.add(dest)\n            originals={n:archive.read(n) for n in archive.namelist()}\n        time_view=timing.build(originals,r,verified['archive_sha256'])\n        report_path='views/d8/'+r['analysis_id']+'/report.md';binding_path='views/d8/'+r['analysis_id']+'/time-bindings.json'\n        members[report_path]=timing.render(time_view,r,report_path);members[binding_path]=encoded(time_view)\n        views.append({'analysis_id':r['analysis_id'],'sample_id':r['sample_id'],'report_path':report_path,'bindings_path':binding_path,'bindings_sha256':sha(members[binding_path])})")
text=change(text,"'merger_version':VERSION,'legacy':legacy","'merger_version':VERSION,'display_views':views,'legacy':legacy")
text=change(text,"    members['result.json']=encoded(result);members['report.md']=report(result)","    members['result.json']=encoded(result);members['report.md']=report(result);members['README.txt']=timing.readme()")
text=change(text,"    links=verify_links(members);stage=", "    timing.verify_readme(members)\n    links=verify_links(members);stage=")
text=change(text,"need(name in {'result.json','report.md','manifest.json','mapping.v2.json','contracts.json'},'unclassified_derived_member')","need(name in {'result.json','report.md','manifest.json','mapping.v2.json','contracts.json','README.txt'} or name in {v[k] for v in views for k in ('report_path','bindings_path')},'unclassified_derived_member')")
text=change(text,"'new_target_requests':0,'new_advisory_queries':0,'old_mapping_edges_preserved'","'new_target_requests':0,'new_advisory_queries':0,'new_executions':0,'timing_display':'recorded server fields; separate client origin','display_views':views,'old_mapping_edges_preserved'")
p.write_text(text,encoding='utf-8',newline='\n')
sys.path.insert(0,str(D));sys.path.insert(0,str(ROOT/'releases/d8-local-0.2.0rc2'));import timing
contract=json.loads((D/'contracts.json').read_bytes());contract['result_fields'].append('display_views')
contract['timing_view_schema']=timing.schema();contract['timing_view_provenance']=timing.provenance()
contract['provenance']['display_views']='recomputed original audit/HTTP field projections, closed schema and SHA256; source execution unchanged'
(D/'contracts.json').write_text(json.dumps(contract,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
(D/'README.md').write_text('''# 安全旁页合并器 0.3.1rc1：时间口径与阅读入口

仅离线报告修订，执行工具仍d8-local-0.2.0rc2；同一批V/N/F/I原件和结论不变。不运行目标，不查公告，不改RC7/质量模板v4、旧版本或证据。
入口 merge.py 参数与0.3.0rc1相同，输出必须选新目录/ZIP，不能覆盖历史交付。
新增views/d8/<analysis_id>/report.md和time-bindings.json。服务端seq/起点/秒数/UTC直接按request_id引用审计字段；客户端年龄直接引用HTTP观察，两种起点分开，不在渲染器计算时差。
原执行包全部原字节留在original/sources/d8，历史报告的客户端口径不覆盖；新主报告只链接新时间页。F嵌入的历史V保持。
I未交付服务端审计：相关字段null、显示未交付，不补0、不从客户端或缓存填入。
根README.txt十二行说明真实路径、校验、合成数据/自测限制。manifest覆盖所有规范ZIP成员。
新派生字段递归闭合/原件来源绑定，全包形态扫描不减；不称新文件经旧持密者逐值扫描。保留旧8条映射边、单位和分母。
300秒/16MiB/4096成员/单成员4MiB限制保持。冻结本版完整文件基线后才生成新包。
''',encoding='utf-8')
print('new projection sources prepared; no target requests or historical writes')
