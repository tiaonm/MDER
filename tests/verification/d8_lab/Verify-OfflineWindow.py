# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Audit retained offline delivery artifacts without target or network access."""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import unquote
import zipfile

ROOT=Path(__file__).resolve().parents[3]
BATCH=ROOT/'runtime/d8/offline-fixtures/20261025T104343Z-04c43f8d'
PREVIEW=ROOT/'runtime/d8/offline-preview/rc2-20261025T1052'
KIT=ROOT/'releases/d8-offline-0.1.0rc1'
def read(p):return json.loads(p.read_bytes())
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def need(ok,why):
    if not ok:raise RuntimeError(why)
def filemap(p):return {x.relative_to(p).as_posix():sha(x) for x in p.rglob('*') if x.is_file()}
record={'schema':'d8-offline-window-audit/v1','at':datetime.now(timezone.utc).isoformat(),'real_sample_executions':0,'target_requests':0,'checks':[]}
def passed(name,**facts):record['checks'].append({'name':name,'passed':True,**facts})
protected=read(ROOT/'runtime/security-delivery/protected-before.json')
for release in protected['releases']:
    need(sha(ROOT/release['baseline'])==release['baseline_sha256'],'legacy baseline changed')
    need(filemap(ROOT/release['release'])==release['files'],'legacy filemap changed')
passed('protected_rc7_v4_d6_d7_filemaps_and_baselines_unchanged',file_counts=[len(r['files']) for r in protected['releases']])
for path,digest in protected['archives'].items():need(sha(ROOT/path)==digest,'historical archive changed')
need(sha(ROOT/'runtime/security-delivery/delivery-v1.zip')=='3f553940ebd18392c6207ce6a15556a0e62557c6cc85c42fd1dc469c389eaa1c','unified original changed')
passed('historical_archives_and_original_unified_zip_unchanged',historical_archives=len(protected['archives']),original_unified_zip=1)
for release,baseline,expected in (
    ('security-delivery-0.1.0rc1','runtime/security-delivery/baselines/security-delivery-0.1.0rc1.json','c3ed5476e0b157f75808620e20b5e53b4de086944ceddc901d8a739b7e0e3182'),
    ('d8-offline-0.1.0rc1','runtime/d8/baselines/d8-offline-0.1.0rc1.json','9a24ff4682510d0f8eff381cd6e5ca4c4628115de23e00aad4de5537f6523dde'),
    ('security-delivery-0.2.0rc1','runtime/security-delivery/baselines/security-delivery-0.2.0rc1.json','5a47b2dc10aa51ed3ada35e8c0b61b6b4aed53263585056178823b15d19c547f'),
    ('security-delivery-0.2.0rc2','runtime/security-delivery/baselines/security-delivery-0.2.0rc2.json','ecce263dcd6a1a05538db474196e0f487deb81041d8ac90c5d7ec1506edb6417')):
    need(sha(ROOT/baseline)==expected,'frozen baseline mismatch')
    expected_files=read(ROOT/baseline)['files'];need(filemap(ROOT/'releases'/release)==expected_files,'frozen filemap mismatch')
    passed('frozen_complete_filemap_'+release,files=len(expected_files),baseline_sha256=expected)
rows=read(BATCH/'fixtures.json')['cases']
for row in rows:
    archive=Path(row['archive']);need(sha(archive)==row['sha256'],'fixture ZIP changed')
    args=[sys.executable,'-X','utf8','-B',str(KIT/'audit_package.py'),'--archive',str(archive),'--sha256',row['sha256']]
    denied=subprocess.run(args,capture_output=True)
    need(denied.returncode!=0,'fixture accepted without explicit option')
    (BATCH/('default-rejection-'+row['sample_declaration']+'.json')).write_bytes(denied.stdout)
    checked=subprocess.run(args+['--allow-offline-fixture'],capture_output=True)
    need(checked.returncode==0,'explicit offline audit failed')
    public=read(archive.parent/'contents/result.json');need(public['real_sample_executions']==0,'fixture promoted')
    (BATCH/('import-audit-'+row['sample_declaration']+'.json')).write_bytes(checked.stdout)
    passed('frozen_import_recomputes_'+row['sample_declaration']+'_and_default_rejects_fixture',archive_sha256=row['sha256'],members=public['secret_verification']['package_members_shape_scanned'],verdict=public['verdict'])
copied=0
for kind,path in [('d6','runtime/d6/delivery-v1/full-report-v1.zip'),('d7','runtime/d7/D7_受控SQLi_证据包_v2.zip')]:
    with zipfile.ZipFile(ROOT/path) as z:
        for member in z.infolist():
            if member.is_dir():continue
            need((PREVIEW/'original/sources'/kind/member.filename).read_bytes()==z.read(member),'legacy source copy changed');copied+=1
passed('original_d6_d7_members_copied_byte_for_byte',members=copied)
links=0
for p in PREVIEW.rglob('*.md'):
    for link in re.findall(r'\]\(([^)]+)\)',p.read_text(encoding='utf-8')):
        link=link.strip().strip('<>')
        if re.match(r'^(?:https?://|mailto:|#)',link):continue
        destination=unquote(link.split('#')[0])
        need(not re.match(r'^(?:[A-Za-z]:|/|\\)',destination),'absolute evidence link')
        target=(p.parent/destination).resolve();need(target.is_relative_to(PREVIEW.resolve()) and target.exists(),'broken or escaped evidence link');links+=1
passed('all_preview_local_markdown_links_relative_existing_and_inside_package',links=links,broken=0)
summary=read(PREVIEW/'result.json');group=summary['groups']['d8_session_lab']
need(group['real_sample_executions']==0 and group['offline_fixture_count']==2,'preview count incorrect')
need(group['counts']['finding']==1 and group['counts']['inconclusive']==1,'inconclusive incorrectly promoted')
need('D8真实样例执行数：0' in (PREVIEW/'report.md').read_text(encoding='utf-8'),'missing front-page zero warning')
passed('preview_separates_fixture_counts_and_keeps_I_inconclusive',real_samples=0,fixtures=2,formal_merged_zip=False)
need(not any(BATCH.rglob('.d8-stage-*')),'uncommitted export stage remains')
passed('successful_exports_leave_no_uncommitted_stage',target_processes_started=0,retained_public_fixture_inputs=True)
(BATCH/'window-audit.json').write_text(json.dumps(record,ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'audit':str(BATCH/'window-audit.json'),'checks':len(record['checks']),'links':links,'real_sample_executions':0},ensure_ascii=False))
