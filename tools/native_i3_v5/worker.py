"""v5薄适配：准确复用v4监督实现，仅换显式包及本worker/诊断身份。"""
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import stat
import sys

PACK='e-development-mechanisms/0.2.4-rc1'
WORKER='tools/native_i3_v5/worker.py'
LEGACY={
 'e-development-mechanisms/0.2.3-rc1':('bfd4e31e5fe2c7ce1f306b7987d89a4e91d66af8d8a2301298c640de4c20644e',
                                     '93043a61f4ca57a27f60bad8b24ad737c8b9a2c8a8e2a708ae69093625783527'),
 'e-development-mechanisms/0.2.2-rc1':('2d56fcf8ff661f1427fdb2b5175066a7bc0c33d00a818bab5faa6975faea2cce',
                                     'e414267c382a571ac8fe26948f4ed5015e567caa817fa912a8040300bafcd97d'),
 'e-development-mechanisms/0.2.1-rc1':('c31c223f1353a05b5c31ccbe34fc4c85c178468a4c655b552e159cab4f2ccc57',
                                     '1724303e01ccef151e91ef7637a7111bad0d8a9b6ec8db3e5868f9ff4a105b4e')}
PACKS=frozenset((PACK,*LEGACY))
BASE_SHA='ae375aff994c8607a98516cbcccb7d93b7a0e4c0d6fbe04ad00833d22e2b82b3'


def _load():
    path=Path(__file__).resolve().parents[2]/'tools/native_i3_v4/worker.py'
    raw=path.read_bytes()
    if hashlib.sha256(raw).hexdigest()!=BASE_SHA:
        raise ValueError('D145_FROZEN_WORKER_CHANGED')
    spec=importlib.util.spec_from_file_location('_native_i3_v5_frozen_v4',path)
    value=importlib.util.module_from_spec(spec)
    exec(compile(raw,str(path),'exec'),value.__dict__)
    # 这是实际生产版本适配，非测试patch；原ABI、来源/清单校验与5000ms不动。
    value.PACK,value.WORKER,value.LEGACY,value.PACKS=PACK,WORKER,LEGACY,PACKS
    value.__file__=__file__
    return value


_impl=_load()
_checked=_impl.checked_composition


def checked_composition(base):
    value=_checked(base)
    rows={row['path']:row for row in value['files']};names=set(rows)
    _impl.require('tools/native_i3_v5/diagnostics.py' in names,'D145_DIAGNOSTIC_NOT_BOUND')
    _impl.require(rows.get('tools/native_i3_v4/worker.py',{}).get('sha256')==BASE_SHA
        and rows.get('tools/native_i3_v4/diagnostics.py',{}).get('sha256')==
        '4a754b0c932679a043ccc399638f554eee13f166809b4e23df17b54c95c9eade','D145_FROZEN_BASE_NOT_BOUND')
    return value


_impl.checked_composition=checked_composition
observed_analysis=_impl.observed_analysis
abi=_impl.abi


def _ordinary(path,base):
    _impl.ordinary(path,base)
    current=base
    for part in ('',*path.relative_to(base).parts):
        if part:
            current=current/part
        info=current.lstat()
        _impl.require(not stat.S_ISLNK(info.st_mode) and not getattr(info,'st_file_attributes',0)&0x400,
                      'D145_AUX_REPARSE')
    return path


def _path(value):
    value=_impl.relative(value)
    _impl.require(not any(ord(char)<32 for char in value),'D145_AUX_PATH')
    return value


def auxiliary_inputs(job_base,job,inventory):
    """仅验证配置传输原件；不把XML事实、类名或HTTP身份写进模型结论。"""
    require=_impl.require
    require(type(inventory) is dict and set(inventory)=={'schema','workspace','snapshot_id','project_id','source_sha256','files'}
            and inventory['schema']=='se.project_inventory/1' and all(inventory[key]==job[key]
                for key in ('workspace','snapshot_id','project_id')),'D145_AUX_INVENTORY_SCOPE')
    require(type(inventory['files']) is list,'D145_AUX_INVENTORY')
    rows={};folded=set()
    for row in inventory['files']:
        require(type(row) is dict and set(row)=={'path','bytes','sha256'},'D145_AUX_INVENTORY_ROW')
        name=_path(row['path'])
        require(name.casefold() not in folded and type(row['bytes']) is int and 0<=row['bytes']<=2097152
                and type(row['sha256']) is str and re.fullmatch('[0-9a-f]{64}',row['sha256']),'D145_AUX_INVENTORY_ROW')
        rows[name]=row;folded.add(name.casefold())
    canonical=lambda value:json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf-8')
    require(hashlib.sha256(canonical(inventory['files'])).hexdigest()==inventory['source_sha256'],'D145_AUX_INVENTORY_SHA')
    supported={row['path']:{key:row[key] for key in ('path','bytes','sha256')} for row in job['files']}
    require(all(name in rows and rows[name]==row for name,row in supported.items()),'D145_AUX_SUPPORTED_IDENTITY')
    extra=set(rows)-set(supported);path=job_base/'static-context-inputs.json'
    if not path.exists() and not path.is_symlink():
        require(not extra,'D145_AUX_DECLARATION_MISSING')
        return {}
    _ordinary(path,job_base)
    value=_impl.document(_impl.read(path,job_base,65536))
    fields={'schema','workspace','project_id','snapshot_id','task_id','inventory_sha256','files'}
    require(type(value) is dict and set(value)==fields and value['schema']=='d145-static-context-inputs/1'
            and all(value[key]==job[key] for key in ('workspace','project_id','snapshot_id','task_id'))
            and value['inventory_sha256']==inventory['source_sha256'],'D145_AUX_SCOPE')
    require(type(value['files']) is list and len(value['files'])<=16,'D145_AUX_COUNT')
    selected={};folded=set();total=0
    for row in value['files']:
        require(type(row) is dict and set(row)=={'path','bytes','sha256','role'}
                and row['role']=='xml_static_context','D145_AUX_ROW')
        name=_path(row['path']);identity={key:row[key] for key in ('path','bytes','sha256')}
        require(name.casefold() not in folded and name in extra and rows[name]==identity
                and type(row['bytes']) is int and 0<=row['bytes']<=262144,'D145_AUX_IDENTITY')
        total+=row['bytes'];require(total<=1048576,'D145_AUX_TOTAL')
        source=job_base/'source'/name;_ordinary(source,job_base)
        raw=_impl.read(source,job_base,262144)
        require(len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256'],'D145_AUX_SOURCE_CHANGED')
        from xml.etree.ElementTree import fromstring,ParseError
        try:
            text=raw.decode('utf-8')
            require(not re.search(r'<!\s*(?:DOCTYPE|ENTITY)\b',text,re.I),'D145_AUX_XML_DECLARATION')
            declaration=re.match(r'^\ufeff?\s*<\?xml\s[^?]*encoding\s*=\s*[\'"]([^\'"]+)',text,re.I)
            require(declaration is None or declaration[1].lower() in ('utf-8','utf8'),'D145_AUX_ENCODING')
            fromstring(text)
        except (UnicodeError,ValueError,ParseError):
            raise ValueError('D145_AUX_XML_REJECTED') from None
        selected[name]=raw;folded.add(name.casefold())
    require(set(selected)==extra,'D145_AUX_SET')
    return selected


def invoke_analysis(analyze,config_type,job,raw_files,rules,models,inventory,auxiliary,*,cancelled):
    # 配置身份由E私有provider再次保守校验；M不从批准说明的classes列表造事实。
    configs=tuple(config_type(logical_path=name,content=body,sha256=hashlib.sha256(body).hexdigest())
                  for name,body in sorted(auxiliary.items()))
    return analyze(job,raw_files,rules,models,cancelled=cancelled,project_inventory=inventory['files'],auxiliary_configs=configs)


def main():
    base,job_base=Path('/opt/project'),Path('/job')
    manifest=checked_composition(base)
    sys.path[:]=[str(base),'/opt/vendor',*[path for path in sys.path if path.startswith('/usr/local/lib')]]
    abi()
    from engine_protocol.rules import RuleJob,canonical,RuleResult,closed,digest
    from engine_protocol.project import BUNDLE,unbundle
    from security_engine.rules.runner import analyze
    from security_engine.rules.config_inputs import AuxiliaryConfig
    from security_engine.semantics.limits import Bounds
    _impl.require(Bounds().file_ms==5000,'I3_FILE_DEADLINE_CHANGED')
    job=_impl.document(_impl.read(job_base/'job.json',job_base,4*1024*1024));accepted=RuleJob.parse(job)
    import os
    _impl.require(job['composition_sha256']==os.environ['NATIVE_COMPOSITION_SHA256'],'JOB_COMPOSITION_CHANGED')
    memory=dict(line.split(':',1) for line in Path('/proc/meminfo').read_text().splitlines())
    _impl.require(int(memory['MemAvailable'].split()[0])*1024>=2*1024**3,'LINUX_MEMORY_BELOW_2GIB')
    raw_files={};total=0
    for row in accepted.files:
        name=_impl.relative(row['path']);raw=_impl.read(job_base/'source'/name,job_base,2097152)
        total+=len(raw);_impl.require(total<=104857600,'I3_SOURCE_TOTAL_LIMIT')
        _impl.require(len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256'],'I3_SOURCE_CHANGED')
        raw_files[name]=raw
    pack=base/'rules'/manifest['rule_pack']
    rules=_impl.document(_impl.read(pack/'rules.json',base,1024*1024))
    models=_impl.document(_impl.read(pack/'models.json',base,1024*1024));pack_name=manifest['rule_pack']
    _impl.require(all(value['id']+'/'+value['version']==pack_name for value in (rules,models)),'I3_PACK_IDENTITY')
    from security_engine.development.catalogue_i3 import documents
    if pack_name==PACK:
        expected_rules,expected_models=documents()
        _impl.require(canonical(rules)==canonical(expected_rules) and canonical(models)==canonical(expected_models),'I3_CATALOGUE_DOCUMENTS_CHANGED')
    else:
        _impl.require((digest(rules),digest(models))==LEGACY[pack_name],'I3_LEGACY_CATALOGUE_CHANGED')
    inventory=_impl.document(_impl.read(job_base/'inventory.json',job_base,4*1024*1024))
    closed(inventory,('schema','workspace','snapshot_id','project_id','source_sha256','files'))
    auxiliary=auxiliary_inputs(job_base,job,inventory)
    def initialise():
        spec=importlib.util.spec_from_file_location('_native_i3_diag',Path(__file__).with_name('diagnostics.py'))
        diagnostics=importlib.util.module_from_spec(spec);spec.loader.exec_module(diagnostics)
        collector=diagnostics.DiagnosticCollector(job,source_reader=lambda entry:raw_files[entry['path']])
        from security_engine.diagnostics import capture
        return collector,capture(collector.observe,max_events=511,max_bytes=240*1024,max_line_bytes=7168)
    def write(raw):
        sys.stderr.buffer.write(raw);sys.stderr.buffer.flush()
    result=observed_analysis(lambda:invoke_analysis(analyze,AuxiliaryConfig,job,raw_files,rules,models,inventory,auxiliary,
        cancelled=lambda:Path('/control/cancel').exists()),initialise,write)
    if result.get('schema')==BUNDLE:
        rule,_=unbundle(result);payload=canonical(result)
    else:
        rule,payload=result,RuleResult.parse(result).encoded_bytes
    sys.stdout.buffer.write(payload+b'\n');sys.stdout.buffer.flush()
    return 3 if rule['control_stop'] else 0

if __name__=='__main__':
    try:
        raise SystemExit(main())
    except Exception:
        import traceback
        traceback.print_exc()
        raise SystemExit(2)
