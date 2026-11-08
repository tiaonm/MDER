"""Explicit ten-file engine/public runtime revision, retaining original bytes/oracles."""
from . import receipts as R
MAP_PATH='engine_revisions/e1_runtimeperf_0_1_0_rc10/release.json'
TARGET='security_engine/source.py'
BASELINE_CONTEXT='revision-baselines/'+TARGET
BASELINE={'path':TARGET,'bytes':4485,'sha256':'7bb26dcde09ee03a4c2f5793bc4d2f27ba24cc08545944be4c16336bcccb098f'}
BASELINES=[{'bytes': 4485, 'path': 'security_engine/source.py', 'sha256': '7bb26dcde09ee03a4c2f5793bc4d2f27ba24cc08545944be4c16336bcccb098f'}, {'bytes': 20542, 'path': 'security_engine/frontends/javascript.py', 'sha256': '95bb82b2d8b027a05598a4c8be08ea86b67c9266ecff9bf8dd68333ed9af2988'}, {'bytes': 4864, 'path': 'engine_protocol/canonical.py', 'sha256': '191471b45eb1dd2f5058dce59c4be05465eaf26d6b1bcc25baa24ed06964ba85'}, {'bytes': 8793, 'path': 'engine_protocol/schema_registry.py', 'sha256': '9ada9bfb974d70c255dde790c0bd441d3acd99bab379b5ce8cbae2a91669fc45'}, {'bytes': 15291, 'path': 'engine_protocol/sources.py', 'sha256': '067c9b26791c90753a0a877eb7c743f53cf5e593c8ea11a46975283f005c8f82'}, {'bytes': 12364, 'path': 'engine_protocol/facts.py', 'sha256': '9a3b24b27c9f3d6d8bf743384f03cecfaa57547b02c2de3288168d6d417c7d02'}, {'bytes': 17070, 'path': 'engine_protocol/artifacts.py', 'sha256': 'c5ca4b53ad91855daeac2430975fbff9ff0fed6246306ceb0a65aeeeeb98d66f'}, {'bytes': 12252, 'path': 'security_engine/artifacts.py', 'sha256': '6164508a31d4b570dd75648a06c1bec62bb11fb1490e15221c1aa85829706cf8'}, {'bytes': 15564, 'path': 'verification/security_engine_v2/support.py', 'sha256': '60f70a406e36641f602222e449f4fe51b7a6648dc81bd13b046a9ba1a2196648'}, {'path': 'security_engine/ir/syntax.py', 'bytes': 5852, 'sha256': 'c4c82fe05f8908c336e7176a57ca578d88d689ab64bef1d0d204bb9ee50219b7'}]
SOURCES=['engine_revisions/e1_runtimeperf_0_1_0_rc10/source.py', 'engine_revisions/e1_runtimeperf_0_1_0_rc10/javascript.py', 'engine_revisions/e1_runtimeperf_0_1_0_rc10/canonical.py', 'engine_revisions/e1_runtimeperf_0_1_0_rc10/schema_registry.py', 'engine_revisions/e1_runtimeperf_0_1_0_rc10/sources.py', 'engine_revisions/e1_runtimeperf_0_1_0_rc10/facts.py', 'engine_revisions/e1_runtimeperf_0_1_0_rc10/artifacts.py', 'engine_revisions/e1_runtimeperf_0_1_0_rc10/engine_artifacts.py', 'engine_revisions/e1_runtimeperf_0_1_0_rc10/fixture_support.py', 'engine_revisions/e1_runtimeperf_0_1_0_rc10/ir_syntax.py']
INVENTORY={'path':'规划/冻结计划/D59_E1_acceptance_inventory_v1.json','bytes':162300,'sha256':'d83037b4052eb9246f1070eeeabe8506271f4a784c3e50fb682495a150d5d0ae'}
def validate(value):
    R.require(type(value) is dict and set(value)=={'schema','artifact_version','base_engine_API_version','not_original_E0002_bytes','original_inventory_ref','mappings'},'SOURCE_REVISION','closed revision required')
    R.require(value['schema']=='e1-source-revision/1' and value['artifact_version']=='e1-runtimeperf/0.1.0-rc10' and value['base_engine_API_version']=='0.1.0-rc1' and value['not_original_E0002_bytes'] is True and value['original_inventory_ref']==INVENTORY,'SOURCE_REVISION','exact revision/oracle identity required')
    R.require(type(value['mappings']) is list and len(value['mappings'])==10,'SOURCE_REVISION','exact ten approved runtime/material files required')
    for n,m in enumerate(value['mappings']):
        old=BASELINES[n]
        R.require(type(m) is dict and set(m)=={'baseline_ref','source_ref','target_path','baseline_context_path'} and m['baseline_ref']==old and m['target_path']==old['path'] and m['baseline_context_path']=='revision-baselines/'+old['path'],'SOURCE_REVISION','baseline/target outside exact scope')
        s=m['source_ref']
        R.require(type(s) is dict and set(s)=={'path','bytes','sha256'} and s['path']==SOURCES[n] and type(s['bytes']) is int and 1<=s['bytes']<=(8192 if n==0 else 32768) and type(s['sha256']) is str and R.HEX.fullmatch(s['sha256']) is not None,'SOURCE_REVISION','bounded source identity required')
    return value
def load(root):return validate(R.loads(R.owned_path(root,MAP_PATH).read_bytes()))
def effective_ref(revision):
    m=validate(revision)['mappings'][0]
    return {**m['source_ref'],'path':m['target_path']}
def effective_refs(revision):return [{**m['source_ref'],'path':m['target_path']} for m in validate(revision)['mappings']]
def verify_selected(root,revision,*,projected):
    revision=validate(revision);refs=[INVENTORY]
    for m in revision['mappings']:
        refs.append(m['source_ref'])
        refs += ([{**m['baseline_ref'],'path':m['baseline_context_path']},{**m['source_ref'],'path':m['target_path']}] if projected else [m['baseline_ref']])
    R.verify_refs(root,refs)
def verify_baseline_refs(root,refs,*,projected):
    revision=load(root);verify_selected(root,revision,projected=projected)
    by={m['target_path']:m['baseline_ref'] for m in revision['mappings']};ordinary=[]
    for x in refs:
        if x['path'] in by:R.require(x==by[x['path']],'SOURCE_REVISION','different baseline cannot be reinterpreted')
        else:ordinary.append(x)
    R.verify_refs(root,ordinary)
def copy_jobs(refs,revision):
    revision=validate(revision);by={}
    for x in refs:
        R.relative(x['path']);old=by.setdefault(x['path'],x)
        R.require(old==x,'SOURCE_REVISION','conflicting original members')
    targets={m['target_path'] for m in revision['mappings']}
    jobs=[(x,x) for name,x in by.items() if name not in targets]
    for m in revision['mappings']:
        R.require(by.get(m['target_path'])==m['baseline_ref'] and by.get(m['source_ref']['path'])==m['source_ref'],'SOURCE_REVISION','both original/new source must be approved')
        jobs.append((m['baseline_ref'],{**m['baseline_ref'],'path':m['baseline_context_path']}))
        jobs.append((m['source_ref'],{**m['source_ref'],'path':m['target_path']}))
    paths=[x['path'] for _,x in jobs]
    R.require(len(paths)==len(set(paths)),'SOURCE_REVISION','duplicate target')
    return jobs
