"""Publish the fixed six gpg-v1 declarations and one NEW pending registry.

Default performs no task I/O. --execute is designated Linux local preparation;
there is no SSH, daemon, DB connection, source import, package or target call.
"""
from __future__ import annotations
import argparse
from copy import deepcopy
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import sys
try:from . import gpg_binding as b
except ImportError:import gpg_binding as b


def fresh(path):
    path=Path(path)
    b.require(path.is_absolute() and path.is_relative_to(b.ROOT) and '..' not in path.parts,'GPG_NEW_OWNED_PATH_REQUIRED')
    b.require(not path.exists() and not path.is_symlink(),'GPG_OUTPUT_ALREADY_EXISTS')
    parent=path.parent
    while not parent.exists():parent=parent.parent
    b.regular(parent,directory=True)
    return path


def write_new(path,raw):
    fresh(path);path.parent.mkdir(mode=0o700,parents=True,exist_ok=True);b.regular(path.parent,directory=True)
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,'O_NOFOLLOW',0),0o444)
    with os.fdopen(fd,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())


def revised_registry(registry,originals,revised,baseline):
    b.validate_yaml_revision(originals,revised,baseline)
    b.require(registry.get('schema')=='d4-registry/v1' and registry.get('generation')==1
        and set(registry.get('projects',{}))=={'inventree','paperless'},'GPG_ORIGINAL_PENDING_REGISTRY_REQUIRED')
    result=deepcopy(registry)
    for ref,item in registry['projects'].items():
        b.require(item.get('prepared') is False and set(item.get('config_sha256',{}))==set(b.NAMES),
            'GPG_PENDING_PROJECT_REQUIRED')
        for name in b.NAMES:
            b.require(item['config_sha256'][name]==b.sha(originals[ref+'/'+name]),'GPG_ORIGINAL_REGISTRY_CONFIG_SHA_DIFFERS')
        result['projects'][ref]['config_dir']=str(b.CONFIG_ROOT/ref)
        result['projects'][ref]['config_sha256']={name:b.sha(revised[ref+'/'+name]) for name in b.NAMES}
    restored=deepcopy(result)
    for ref in result['projects']:
        for key in ('config_dir','config_sha256'):restored['projects'][ref][key]=deepcopy(registry['projects'][ref][key])
    b.require(restored==registry,'GPG_UNAPPROVED_PENDING_REGISTRY_CHANGE')
    return result


def execute():
    b.require(sys.platform=='linux' and sys.dont_write_bytecode,'GPG_DESIGNATED_LINUX_B_REQUIRED')
    b.approved();baseline_raw=b.read(b.TOOL_ROOT/'input-baseline.json',expected=b.INPUT_BASELINE_SHA)
    baseline=b.decode(baseline_raw);old_raw=b.read(b.OLD_REGISTRY,expected=b.OLD_REGISTRY_SHA);registry=b.decode(old_raw)
    b.read(b.READINESS_BASELINE,expected=b.READINESS_BASELINE_SHA)
    originals={ref+'/'+name:b.read(Path(item['config_dir'])/name,maximum=65536)
        for ref,item in registry['projects'].items() for name in b.NAMES}
    revised={ref+'/'+name:b.read(b.TOOL_ROOT/'project-inputs'/ref/name,maximum=65536)
        for ref in ('inventree','paperless') for name in b.NAMES}
    new=revised_registry(registry,originals,revised,baseline)
    files={b.CONFIG_ROOT/Path(name):raw for name,raw in revised.items()}
    files[b.INPUT_BASELINE]=baseline_raw;files[b.NEW_REGISTRY]=b.encoded(new)
    result_path=b.TOOL_ROOT/'inputs-result.json'
    for path in (*files,result_path):fresh(path)
    b.require(not b.CONFIG_ROOT.exists(),'GPG_CONFIG_ROOT_ALREADY_EXISTS')
    for path,raw in files.items():write_new(path,raw)
    b.require(b.read(b.OLD_REGISTRY)==old_raw and all(b.read(Path(registry['projects'][name.split('/')[0]]['config_dir'])/name.split('/')[1])==raw
        for name,raw in originals.items()),'GPG_ORIGINAL_INPUT_CHANGED')
    result={'schema':'d4-gpg-v1-input-preparation/v1','environment_revision':b.REVISION,'platform_version':b.VERSION,
        'platform_baseline_sha256':b.BASELINE,'recorded_at':datetime.now(timezone.utc).isoformat(),
        'input_baseline':{'path':str(b.INPUT_BASELINE),'sha256':b.INPUT_BASELINE_SHA},
        'pending_registry':{'path':str(b.NEW_REGISTRY),'sha256':b.sha(files[b.NEW_REGISTRY])},
        'files':[{'path':str(p),'sha256':b.sha(raw)} for p,raw in sorted(files.items())],
        'changed_yaml_files':1,'unchanged_yaml_files':5,'originals_unchanged':True,
        'database_changes':0,'container_actions':0,'project_executions':0}
    write_new(result_path,b.encoded(result));print(json.dumps({'prepared':True,'result':str(result_path),
        'pending_registry_sha256':result['pending_registry']['sha256']}));return 0


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--execute',action='store_true');args=parser.parse_args(argv)
    if not args.execute:print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'database_changes':0,'container_actions':0}));return 0
    return execute()


if __name__=='__main__':raise SystemExit(main())
