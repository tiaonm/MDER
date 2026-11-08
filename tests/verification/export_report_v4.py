# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Offline, strictly bounded template-v1 to template-v2 report projection.

No database, target, execution service, historical object mutation, or new Run.
The nine previously authorized report packages are the projection's sources.
"""
from __future__ import annotations
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path

import argparse
from copy import deepcopy
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import sys
import zipfile

import export_report_v2 as packages
from export_report_v3 import report_metadata

ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / 'runtime/reports/template-v2-rc4'
V1_SHA = '065f1260d212e75330432b8d89185213b97c1fdceb26664db59e40fdaf5d69d9'
V2_SHA = '6a0e09099d486ad9da570be217440fc85c4a3361030f8ec252409b4582a89652'
OLD = '执行数统计已提交观察中实际启动的检查，readiness 不计；未发出 HTTP 不等于检查未执行。'
NEW = '「执行」指检查已启动；连接失败时未发出 HTTP，但该检查仍计为已执行、判定为**错误**。'
AUDITS = (
    ('d2', ROOT / 'runtime/d2/report-v3/export_audit.json',
     'f015ec4248fbf0e2c8a1ecd534242b1377941ef09ce315e2e28f0ee803767085'),
    ('d3', ROOT / 'runtime/d3/report-v1-rc3/export_audit.json',
     'b899f02799dff54603d0a35eef9511d36af5c2b752e483f82b1b14bb6e294ce2'),
)
D3_RESULT = ROOT / 'runtime/d3/checks/20261022T132531Z-b2084c09/result.json'
RECOVERY_RESULT = ROOT / 'runtime/d3/reconciliations/20261022T132417Z-0141150e/result.json'
Error = packages.ExportError
sha, read, regular, write_new = packages.sha, packages.read, packages.regular, packages.write_new


def bytes_sha(raw):
    return hashlib.sha256(raw).hexdigest()


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def markdown(path):
    # Preserve historical CRLF/LF bytes; Path.read_text normalizes CRLF.
    return regular(path).read_bytes().decode('utf-8')


def metadata(text):
    return report_metadata(text.replace('\r\n','\n'))


def template_metadata():
    folder = working_path(ROOT, 'platform/src/quality_platform/templates')
    old, new = regular(folder / 'customer_observation_v1.md'), regular(folder / 'customer_observation_v2.md')
    old_raw, new_raw = old.read_bytes(), new.read_bytes()
    if (bytes_sha(old_raw) != V1_SHA or old_raw.count(OLD.encode()) != 1
            or bytes_sha(new_raw) != V2_SHA
            or new_raw != old_raw.replace(OLD.encode(), NEW.encode(), 1)):
        raise Error('REPORT_TEMPLATE_CHANGE_NOT_AUTHORIZED')
    sys.path.insert(0, str(working_path(ROOT, 'platform/src')))
    from quality_platform import __version__
    from quality_platform.d2_evidence import report_template_metadata
    active = report_template_metadata()
    if (__version__ != '0.3.0rc4' or active['version'] != 'v2'
            or active['sha256'] != bytes_sha(new_raw) or active['generator_version'] != __version__):
        raise Error('REPORT_ACTIVE_TEMPLATE_VERSION_MISMATCH')
    return {'version':'v2', 'sha256':bytes_sha(new_raw), 'generator_version':'v0.3.0rc4'}, {
        str(old):bytes_sha(old_raw), str(new):bytes_sha(new_raw)}


def project_v1_markdown(markdown, *, source_sha256, source_metadata, template, generated_at):
    """Only the approved sentence and report-generation metadata may change."""
    actual = metadata(markdown)
    if bytes_sha(markdown.encode('utf-8')) != source_sha256 or actual != source_metadata:
        raise Error('REPORT_SOURCE_METADATA_OR_DIGEST_MISMATCH')
    if actual['template_version'] != 'v1' or actual['template_sha256'] != V1_SHA:
        raise Error('REPORT_SOURCE_FROZEN_TEMPLATE_V1_REQUIRED')
    try:
        generated = datetime.fromisoformat(generated_at)
        if not generated_at.endswith('Z') or generated.utcoffset() is None:
            raise ValueError
    except (ValueError, TypeError):
        raise Error('REPORT_GENERATION_UTC_REQUIRED') from None
    if (template.get('version') != 'v2' or template.get('generator_version') != 'v0.3.0rc4'
            or template.get('sha256') != V2_SHA):
        raise Error('REPORT_NEW_TEMPLATE_METADATA_INVALID')
    footer = ('执行平台 ' + actual['execution_platform_version'] + ' · 报告生成器 '
        + actual['generator_version'] + ' · 报告模板 v1 · 生成于 ' + actual['generated_at'])
    new_footer = ('执行平台 ' + actual['execution_platform_version'] + ' · 报告生成器 '
        + template['generator_version'] + ' · 报告模板 v2 · 生成于 ' + generated_at)
    old_digest = '模板文件摘要（SHA256）：' + V1_SHA
    new_digest = '模板文件摘要（SHA256）：' + template['sha256']
    if (markdown.count(OLD) != 1 or NEW in markdown or markdown.count(footer) != 1
            or markdown.count(old_digest) != 1):
        raise Error('REPORT_SOURCE_PROJECTION_ANCHORS_INVALID')
    projected = markdown.replace(OLD, NEW, 1).replace(footer, new_footer, 1).replace(old_digest, new_digest, 1)
    # Reverse exactly the three permitted substitutions, retaining all facts.
    if projected.replace(NEW, OLD, 1).replace(new_footer, footer, 1).replace(new_digest, old_digest, 1) != markdown:
        raise Error('REPORT_UNAUTHORIZED_BODY_CHANGE')
    return projected


def inspect_source(audit_path, *, expected_sha256, family):
    """Verify the original audited six-file packages and original ZIP bytes."""
    audit_path = regular(audit_path)
    if sha(audit_path) != expected_sha256:
        raise Error('REPORT_SOURCE_AUDIT_DIGEST_MISMATCH')
    audit = read(audit_path)
    if audit.get('passed') is not True or family not in {'d2','d3'}:
        raise Error('REPORT_PASSED_SOURCE_AUDIT_REQUIRED')
    expected_names = {'normal','after-stage','after-move'} if family=='d2' else {
        'deadline','connection_failure','manual_cancel','normal','http_timeout','original-unknown-stop-resolution'}
    sources = audit.get('packages',[])
    if len(sources) != len(expected_names) or {x.get('scenario') for x in sources} != expected_names:
        raise Error('REPORT_SOURCE_PACKAGE_SET_INVALID')
    hashes = {str(audit_path):sha(audit_path)}
    result = []
    for item in sources:
        source = regular(item['directory'],directory=True) if family=='d2' else regular(Path(item['report']).parent,directory=True)
        archive = regular(item['zip'])
        if sha(archive) != item['zip_sha256']:
            raise Error('REPORT_SOURCE_ZIP_DIGEST_MISMATCH')
        expected = item['expected_files']
        packages.verify_bundle(source, expected)
        with zipfile.ZipFile(archive) as zipped:
            if len(zipped.namelist()) != 6 or set(zipped.namelist()) != set(expected):
                raise Error('REPORT_SOURCE_ZIP_FILE_SET_INVALID')
            for name, file_metadata in expected.items():
                packages.relative_path(name)
                if zipped.read(name) != (source/name).read_bytes():
                    raise Error('REPORT_SOURCE_ZIP_BYTES_MISMATCH')
                hashes[str(regular(source/name))] = file_metadata['sha256']
        hashes[str(archive)] = sha(archive)
        text = markdown(source/'report.md')
        own = metadata(text)
        execution = 'v0.2.0rc2' if family=='d2' else ('v0.3.0rc2' if item['scenario']=='original-unknown-stop-resolution' else 'v0.3.0rc3')
        generator = 'v0.2.0rc4' if family=='d2' else 'v0.3.0rc3'
        if (own['execution_platform_version'] != execution or own['generator_version'] != generator
                or own['template_version'] != 'v1' or own['template_sha256'] != V1_SHA
                or (family=='d2' and own != item['report_metadata'])):
            raise Error('REPORT_SOURCE_VERSION_BINDING_INVALID')
        packages.uuid_text(item['run_id'])
        result.append({'name':family+'-'+item['scenario'], 'family':family,'source':source,
            'run_id':item['run_id'],'observation_id':item.get('observation_id'),
            'expected_files':deepcopy(expected),'source_metadata':own})
    return result, hashes, audit


def inputs():
    sources, hashes = [], {}
    for family,path,expected_sha in AUDITS:
        found,preserved,audit = inspect_source(path,expected_sha256=expected_sha,family=family)
        if family=='d3':
            for result_path, field in [(D3_RESULT,'source_result_sha256'),(RECOVERY_RESULT,'reconciliation_result_sha256')]:
                if sha(regular(result_path)) != audit[field]:raise Error('REPORT_ORIGINAL_RESULT_BINDING_INVALID')
                hashes[str(result_path)] = sha(result_path)
            matrix, recovery = read(D3_RESULT), read(RECOVERY_RESULT)
            if matrix.get('passed') is not True or recovery.get('passed') is not True:
                raise Error('REPORT_PASSED_SOURCE_RESULT_REQUIRED')
            observations = {x['run_id']:x['observation_id'] for x in matrix['runs']}
            observations[recovery['run_id']] = recovery['observation_id']
            for item in found:item['observation_id'] = observations[item['run_id']]
        for item in found:
            packages.uuid_text(item['observation_id'])
            text=markdown(item['source']/'report.md')
            for key in ['run_id','observation_id']:
                if '| '+key+' | '+item[key]+' |' not in text:
                    raise Error('REPORT_ORIGINAL_RUN_OBSERVATION_MISMATCH')
        sources.extend(found);hashes.update(preserved)
    if len(sources)!=9 or len({x['name'] for x in sources})!=9:
        raise Error('REPORT_EXPECTED_NINE_SOURCE_PACKAGES')
    return sources, hashes


def prepare():
    template, template_hashes = template_metadata()
    sources, original = inputs();original.update(template_hashes)
    sys.path.insert(0,str(working_path(ROOT, 'platform/src')))
    from quality_platform.release import verify_release
    baseline=ROOT/'runtime/reports/platform-0.3.0rc4.json'
    release=verify_release(working_path(ROOT, 'platform'),baseline)
    original[str(baseline)]=sha(baseline)
    return template, sources, original, release


def execute(output_root):
    template, sources, original, release = prepare()
    output_root=regular(output_root,missing=True)
    if output_root.exists():raise Error('REPORT_EXPORT_OVERWRITE_DENIED')
    output_root.mkdir(parents=True,exist_ok=False)
    audit={'kind':'offline_report_template_v2_projection','started_at':utc_now(),
        'new_execution':False,'new_runs':0,'database_contacted':False,'services_started':False,
        'projection_source':'Previously authorized report Markdown and audited evidence packages; no reconstructed DB context',
        'template':template,'release':release,'delivery_artifact':'zip','directories':'Preview copies; ZIP is delivery',
        'original_sources':original,'packages':[]}
    for item in sources:
        package=output_root/item['name'];package.mkdir(exist_ok=False)
        expected=deepcopy(item['expected_files'])
        source_markdown=markdown(item['source']/'report.md')
        projected=project_v1_markdown(source_markdown,source_sha256=expected['report.md']['sha256'],
            source_metadata=item['source_metadata'],template=template,generated_at=utc_now())
        for name in expected:
            destination=package.joinpath(*packages.relative_path(name).parts)
            destination.parent.mkdir(parents=True,exist_ok=True)
            raw=projected.encode('utf-8') if name=='report.md' else (item['source']/name).read_bytes()
            write_new(destination,raw)
            if name=='report.md':expected[name]={'sha256':bytes_sha(raw),'size_bytes':len(raw)}
        checked=packages.verify_bundle(package,expected);archive=output_root/(item['name']+'.zip')
        packages.make_zip(package,archive,expected)
        migration=packages.migration_check(package,archive,expected)
        audit['packages'].append({'name':item['name'],'run_id':item['run_id'],'observation_id':item['observation_id'],
            'source_directory':str(item['source']),'source_report_sha256':item['expected_files']['report.md']['sha256'],
            'source_metadata':item['source_metadata'],'directory':str(package),'zip':str(archive),
            'zip_sha256':sha(archive),'expected_files':expected,'report_metadata':metadata(projected),
            'validation':checked,'relocation':migration})
    audit.update(finished_at=utc_now(),original_sources_unchanged=all(sha(Path(p))==value for p,value in original.items()))
    audit['passed']=len(audit['packages'])==9 and audit['original_sources_unchanged']
    write_new(output_root/'export_audit.json',packages.json_bytes(audit))
    if not audit['passed']:raise Error('REPORT_SOURCE_CHANGED_DURING_EXPORT')
    return audit


def check_export(output_root):
    audit=read(Path(output_root)/'export_audit.json')
    if audit.get('passed') is not True or len(audit.get('packages',[]))!=9:
        raise Error('REPORT_NINE_EXPORTED_PACKAGES_REQUIRED')
    if not all(sha(Path(p))==value for p,value in audit['original_sources'].items()):
        raise Error('REPORT_ORIGINAL_SOURCE_CHANGED')
    for item in audit['packages']:
        source=regular(item['source_directory'],directory=True);package=regular(item['directory'],directory=True)
        original=markdown(source/'report.md')
        projected=project_v1_markdown(original,source_sha256=item['source_report_sha256'],
            source_metadata=item['source_metadata'],template=audit['template'],generated_at=item['report_metadata']['generated_at'])
        if (package/'report.md').read_bytes()!=projected.encode('utf-8'):
            raise Error('REPORT_UNAUTHORIZED_BODY_CHANGE')
        packages.verify_bundle(package,item['expected_files'])
        archive=regular(item['zip'])
        if sha(archive)!=item['zip_sha256']:raise Error('REPORT_ZIP_DIGEST_MISMATCH')
        with zipfile.ZipFile(archive) as zipped:
            if set(zipped.namelist())!=set(item['expected_files']) or len(zipped.namelist())!=6:
                raise Error('REPORT_ZIP_FILE_SET_MISMATCH')
            if any(zipped.read(name)!=(package/name).read_bytes() for name in item['expected_files']):
                raise Error('REPORT_ZIP_DIGEST_MISMATCH')
    return {'passed':True,'packages':9,'new_execution':False,'database_contacted':False}


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    mode=parser.add_mutually_exclusive_group();mode.add_argument('--execute',action='store_true');mode.add_argument('--check',action='store_true')
    parser.add_argument('--output-root',type=Path,default=OUTPUT);args=parser.parse_args(argv)
    try:
        if args.execute:
            audit=execute(args.output_root);output={'passed':audit['passed'],'packages':len(audit['packages']),'audit':str(args.output_root/'export_audit.json')}
        elif args.check:output=check_export(args.output_root)
        else:
            template,sources,original,release=prepare()
            output={'prepared_only':True,'packages_planned':len(sources),'source_files_verified':len(original),
                'template':template,'release':release,'new_execution':False,'database_contacted':False,
                'services_started':False,'files_written':0,'output_root':str(args.output_root)}
        print(__import__('json').dumps(output,ensure_ascii=True));return 0
    except Exception as exc:
        print(__import__('json').dumps({'passed':False,'error':getattr(exc,'code','REPORT_OFFLINE_EXPORT_FAILED'),'detail':str(exc)},ensure_ascii=True));return 1


if __name__=='__main__':raise SystemExit(main())
