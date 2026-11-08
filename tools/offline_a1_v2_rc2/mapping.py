"""Serialization and typed input mapping, never starts an engine."""
import copy
try:
    from .common import require,strict_json,typed,same_tree,tree_digest,relative_path,verify_file
except ImportError:
    from common import require,strict_json,typed,same_tree,tree_digest,relative_path,verify_file

def yaml_load(raw,backend='pyyaml'):
    if backend=='pyyaml':
        import yaml
        class StrictLoader(yaml.SafeLoader):pass
        def mapping(loader,node,deep=False):
            require(node.tag=='tag:yaml.org,2002:map','YAML_MAP_TAG');d={}
            for k,v in node.value:
                key=loader.construct_object(k,deep=deep)
                require(type(key) is str and key not in d,'YAML_DUPLICATE_OR_NONSTRING_KEY')
                d[key]=loader.construct_object(v,deep=deep)
            return d
        StrictLoader.add_constructor('tag:yaml.org,2002:map',mapping)
        for event in yaml.parse(raw,Loader=StrictLoader):
            require(getattr(event,'anchor',None) is None and not isinstance(event,yaml.events.AliasEvent),'YAML_ALIAS_OR_ANCHOR')
            tag=getattr(event,'tag',None)
            require(tag is None or tag in {'tag:yaml.org,2002:'+t for t in ('map','seq','str','null','bool','int','float')},'YAML_CUSTOM_TAG')
        value=yaml.load(raw,Loader=StrictLoader)
    else:
        require(backend=='ruamel','YAML_BACKEND')
        from ruamel.yaml import YAML
        y=YAML(typ='safe',pure=True);y.allow_duplicate_keys=False
        for event in y.parse(raw):
            require(getattr(event,'anchor',None) is None and type(event).__name__!='AliasEvent','YAML_ALIAS_OR_ANCHOR')
            tag=getattr(event,'tag',None)
            require(tag is None or str(tag) in {'tag:yaml.org,2002:'+t for t in ('map','seq','str','null','bool','int','float')},'YAML_CUSTOM_TAG')
        value=y.load(raw)
    typed(value);return value

def yaml_dump(value):
    import yaml
    class NoAliasDumper(yaml.SafeDumper):
        def ignore_aliases(self,data):return True
    raw=yaml.dump(value,Dumper=NoAliasDumper,allow_unicode=True,sort_keys=False,default_flow_style=False,
        width=4096,line_break='\n',explicit_start=False,explicit_end=False).encode('utf-8')
    same_tree(value,yaml_load(raw));return raw

def pointer_parts(pointer):
    require(type(pointer) is str and pointer.startswith('/'),'JSON_POINTER')
    return [x.replace('~1','/').replace('~0','~') for x in pointer[1:].split('/')]
def pointer_value(value,pointer):
    for k in pointer_parts(pointer):value=value[int(k)] if type(value) is list else value[k]
    return value
def changed_pattern(value,pointer,new_value):
    value=copy.deepcopy(value);parts=pointer_parts(pointer);node=value
    for k in parts[:-1]:node=node[int(k)] if type(node) is list else node[k]
    k=parts[-1];require(k=='pattern' and type(node[k]) is str and type(new_value) is str,'SINGLE_PATTERN_LEAF')
    node[k]=new_value;return value

def expected_tree(row,sources):
    role=row['role']
    if role=='normal':return sources[row['source_name']]
    if role=='probe':return changed_pattern(sources[row['source_name']],row['json_pointer'],row['replacement_pattern'])
    require(role in {'control','metachecks'},'MATERIAL_ROLE');return row['definition_tree']

def verify_material(row,raw,sources,backend='pyyaml'):
    rel=relative_path(row['relative_path'])
    require(rel.endswith('.yaml') and not rel.endswith('.test.yaml'),'YAML_TARGET_EXTENSION')
    require(len(raw)==row['bytes'],'MATERIAL_SIZE')
    try:from .common import digest
    except ImportError:from common import digest
    require(digest(raw)==row['sha256'],'MATERIAL_HASH')
    value=yaml_load(raw,backend);same_tree(value,expected_tree(row,sources))
    require(tree_digest(value)==row['typed_tree_sha256'],'MATERIAL_TYPED_HASH')
    if row['role']=='normal':
        require([x['id'] for x in value['rules']]==row['rule_ids'],'ORIGINAL_RULE_IDS')
    return {'relative_path':rel,'sha256':row['sha256'],'typed_tree_sha256':tree_digest(value),'backend':backend}

def verify_material_set(lock,root,source_root,backend='pyyaml'):
    from pathlib import Path
    lock_contract(lock)
    sources={}
    for row in lock['source_configs']:
        raw=verify_file(Path(source_root)/row['name'],row);sources[row['name']]=strict_json(raw)
    require([len(sources[x]['rules']) for x in ('rules.json','sql.json','baseline.json')]==[3,2,8],'SOURCE_RULE_COUNTS')
    ids=[x['id'] for s in sources.values() for x in s['rules']];require(len(ids)==13 and len(set(ids))==13,'THIRTEEN_IDS')
    receipts=[verify_material(row,verify_file(Path(root)/row['relative_path'],row),sources,backend) for row in lock['materials']]
    return {'receipts':receipts,'original_rule_ids':ids,'rule_count':13,'material_count':len(receipts)}

def lock_contract(lock):
    require(lock.get('method_version')=='0.2.0-rc2','LOCK_VERSION')
    framing=lock.get('framing_contract',{})
    require(framing.get('id')=='linux-core-single-config-strict/v1' and framing.get('max_stream_bytes')==524288
        and framing.get('max_prefix_bytes')==4096 and framing.get('max_progress_records')==64
        and framing.get('max_completed_file_records')==1 and framing.get('extra_targets_allowed')==0
        and framing.get('CLI_progress_allowed') is False,'LOCK_FRAMING_SCOPE')
    rows=lock['materials'];groups={r:[x for x in rows if x['role']==r] for r in ('normal','probe','control','metachecks')}
    require([len(groups[r]) for r in ('normal','probe','control','metachecks')]==[3,13,12,1] and len(rows)==29,'LOCK_MATERIAL_COUNTS')
    require(len({x['case_id'] for x in rows})==29 and len({x['relative_path'] for x in rows})==29,'LOCK_DUPLICATES')
    ids=[i for row in groups['normal'] for i in row['rule_ids']]
    require([len(x['rule_ids']) for x in groups['normal']]==[3,2,8] and len(set(ids))==13,'LOCK_ORIGINAL_IDS')
    require({x['rule_id'] for x in groups['probe']}==set(ids),'LOCK_PROBE_RULE_COVERAGE')
    meta_ids=lock['metacheck_ids'];require(len(meta_ids)==len(set(meta_ids))==6 and lock['meta_registry_missed']==0,'LOCK_METACHECK_IDS')
    require(groups['metachecks'][0]['rule_ids']==meta_ids,'LOCK_METACHECK_ROW')
    bad=[x for x in groups['control'] if x['control_role']=='bad'];good=[x for x in groups['control'] if x['control_role']=='good']
    require(len(bad)==len(good)==6 and {x['expected_metacheck_ids'][0] for x in bad}==set(meta_ids),'LOCK_CONTROL_IDS')
    expected=[x['relative_path'] for x in groups['normal']+groups['control']]
    require(lock['meta_scan_targets']==expected and len(set(expected))==15,'LOCK_EXPLICIT_TARGETS')
    return True
