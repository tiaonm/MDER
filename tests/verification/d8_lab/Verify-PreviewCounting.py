# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read-only verification of the new offline projection; no target access."""
import hashlib
import json
from pathlib import Path
import re
import sys
from urllib.parse import unquote
import zipfile

ROOT=Path(__file__).resolve().parents[3]
DIAG=Path(sys.argv[1]).resolve()
def read(p):return json.loads(p.read_bytes())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def need(ok,reason):
    if not ok:raise RuntimeError(reason)
def filemap(p):return {x.relative_to(ROOT).as_posix():sha(x) for x in p.rglob('*') if x.is_file()}
checks=[]
def passed(name,**facts):checks.append({'name':name,'passed':True,**facts})
receipt=read(DIAG/'preview-receipt.json');preview=Path(receipt['output']).resolve()
need(preview.is_relative_to(ROOT/'runtime/d8/offline-preview'),'not offline preview')
before=read(DIAG/'protected-before.json')
for path,digest in before['files'].items():need(sha(ROOT/path)==digest,'protected file changed')
for name in before['roots']:
    expected={p:v for p,v in before['files'].items() if p.startswith(name+'/')}
    need(filemap(ROOT/name)==expected,'protected file set changed')
passed('all_protected_releases_baselines_archives_and_old_previews_unchanged',files=len(before['files']),complete_roots=len(before['roots']))
basepath=ROOT/'runtime/security-delivery/baselines/security-delivery-0.2.0rc3.json'
base=read(basepath);release=ROOT/'releases/security-delivery-0.2.0rc3'
need({p.relative_to(release).as_posix():sha(p) for p in release.rglob('*') if p.is_file()}==base['files'],'new release changed')
passed('new_frozen_complete_filemap_matches',files=len(base['files']),baseline_sha256=sha(basepath))
summary=read(preview/'result.json');old=read(ROOT/'runtime/d8/offline-preview/rc2-20261025T1052/result.json')
need(summary['schema']=='security-sidecar-summary/v3' and summary['mapping_version']=='v2','summary contract not versioned')
g=summary['groups']['d8_session_lab']
need(g['denominator']==0 and g['real_sample_executions']==0 and g['offline_fixture_count']==2 and g['declared_sample_types']==4,'wrong denominator')
need(all(x is None for x in g['counts'].values()),'no real samples but result count exists')
need(all(x['normalized_code'] is None and x['normalized_verdict'] is None and x['real_sample_executions']==0 and x['fixture_evaluation'] for x in summary['d8_items']),'fixture normalized result exists')
passed('zero_real_denominator_has_no_normalized_values_or_result_counts',real_samples=0,fixtures=2)
need(all(summary['groups'][k]==old['groups'][k] for k in ('d6','d7')) and summary['legacy']['items']==old['legacy']['items'],'legacy result changed')
passed('d6_d7_groups_and_all_original_items_unchanged')
text=(preview/'report.md').read_text(encoding='utf-8')
need('| d8_session_lab 自建靶场 / 认证会话 | 4类样例（0真实/2夹具） | — | — | — | — |' in text,'D8 total row missing')
for sample in ('V','I'):
    rows=[r for r in text.splitlines() if r.startswith('| '+sample+' |')]
    need(len(rows)==1 and rows[0].split('|')[4].strip()=='—' and '夹具原判定' in rows[0],'fixture report value populated')
need('N（安全参考）与F（修复复测）' in text and '尚未交付' in text and (preview/'d8-progress.md').is_file(),'missing implementation limit')
passed('total_table_has_third_row_detail_values_blank_and_NF_limit_explicit')
copied=0
source_pairs=[('d6',ROOT/'runtime/d6/delivery-v1/full-report-v1.zip'),('d7',ROOT/'runtime/d7/D7_受控SQLi_证据包_v2.zip')]
for item in summary['d8_items']:
    original=ROOT/'runtime/d8/offline-fixtures/20261025T104343Z-04c43f8d'/('export-'+item['sample_id'])/'delivery.zip'
    source_pairs.append(('d8/'+item['analysis_id'],original))
for namespace,path in source_pairs:
    with zipfile.ZipFile(path) as z:
        for entry in z.infolist():
            if entry.is_dir():continue
            need((preview/'original/sources'/namespace/entry.filename).read_bytes()==z.read(entry),'source bytes changed');copied+=1
passed('every_imported_d6_d7_d8_member_copied_byte_for_byte',members=copied)
links=0
for p in preview.rglob('*.md'):
    for link in re.findall(r'\]\(([^)]+)\)',p.read_text(encoding='utf-8')):
        link=link.strip().strip('<>')
        if re.match(r'^(https?://|mailto:|#)',link):continue
        link=unquote(link.split('#')[0]);need(not re.match(r'^(?:[A-Za-z]:|/|\\)',link),'absolute path')
        target=(p.parent/link).resolve();need(target.is_relative_to(preview) and target.exists(),'broken link');links+=1
need(links==receipt['local_links'],'link count mismatch')
passed('all_local_markdown_links_relative_inside_preview_and_existing',links=links,broken=0)
need(not receipt['formal_zip_published'] and not any(preview.rglob('*.zip')) and summary['new_target_requests']==0,'formal or live artifact claimed')
passed('output_remains_offline_preview_without_new_detection_or_formal_zip',real_sample_executions=0,target_requests=0)
out=DIAG/'projection-audit.json'
need(not out.exists(),'refuse overwrite')
out.write_text(json.dumps({'schema':'d8-preview-counting-audit/v1','checks':checks,'real_sample_executions':0,'target_requests':0},ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'checks':len(checks),'links':links,'copied_members':copied,'audit':str(out)},ensure_ascii=False))
