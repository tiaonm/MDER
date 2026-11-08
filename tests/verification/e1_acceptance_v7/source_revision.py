"""One explicit E1 source revision; original bytes and tests remain verifiable."""
from . import receipts as R

MAP_PATH = 'engine_revisions/e1_span_0_1_0_rc2/release.json'
TARGET = 'security_engine/source.py'
SOURCE = 'engine_revisions/e1_span_0_1_0_rc2/source.py'
BASELINE_CONTEXT = 'revision-baselines/security_engine/source.py'
BASELINE = {'path':TARGET,'bytes':4485,'sha256':'7bb26dcde09ee03a4c2f5793bc4d2f27ba24cc08545944be4c16336bcccb098f'}
INVENTORY = {'path':'规划/冻结计划/D59_E1_acceptance_inventory_v1.json','bytes':162300,
             'sha256':'d83037b4052eb9246f1070eeeabe8506271f4a784c3e50fb682495a150d5d0ae'}


def validate(value):
    R.require(type(value) is dict and set(value)=={'schema','artifact_version','base_engine_API_version',
              'not_original_E0002_bytes','original_inventory_ref','mappings'},'SOURCE_REVISION','closed revision required')
    R.require(value['schema']=='e1-source-revision/1' and value['artifact_version']=='e1-span/0.1.0-rc2'
              and value['base_engine_API_version']=='0.1.0-rc1' and value['not_original_E0002_bytes'] is True
              and value['original_inventory_ref']==INVENTORY,
              'SOURCE_REVISION','exact revision and original oracle identity required')
    R.require(type(value['mappings']) is list and len(value['mappings'])==1,
              'SOURCE_REVISION','only one declared source file may differ')
    m=value['mappings'][0]
    R.require(type(m) is dict and set(m)=={'baseline_ref','source_ref','target_path','baseline_context_path'}
              and m['baseline_ref']==BASELINE and m['target_path']==TARGET
              and m['baseline_context_path']==BASELINE_CONTEXT,
              'SOURCE_REVISION','baseline or target differs from approved single-file scope')
    s=m['source_ref']
    R.require(type(s) is dict and set(s)=={'path','bytes','sha256'} and s['path']==SOURCE
              and type(s['bytes']) is int and 1<=s['bytes']<=8192
              and type(s['sha256']) is str and R.HEX.fullmatch(s['sha256']) is not None,
              'SOURCE_REVISION','exact bounded new source identity required')
    return value


def load(root): return validate(R.loads(R.owned_path(root,MAP_PATH).read_bytes()))


def effective_ref(revision):
    m=validate(revision)['mappings'][0]
    return {**m['source_ref'],'path':TARGET}


def verify_selected(root, revision, *, projected):
    m=validate(revision)['mappings'][0]
    R.verify_refs(root,[m['source_ref'],INVENTORY])
    if projected:
        R.verify_refs(root,[{**BASELINE,'path':BASELINE_CONTEXT},effective_ref(revision)])
    else:
        R.verify_refs(root,[BASELINE])


def verify_baseline_refs(root, refs, *, projected):
    revision=load(root)
    verify_selected(root,revision,projected=projected)
    ordinary=[]
    for x in refs:
        if x['path']==TARGET:
            R.require(x==BASELINE,'SOURCE_REVISION','a different baseline may not be reinterpreted')
        else: ordinary.append(x)
    R.verify_refs(root,ordinary)


def copy_jobs(refs, revision):
    """Build an explicit source->target map, not sys.modules/runtime patching."""
    revision=validate(revision)
    by={}
    for x in refs:
        R.relative(x['path'])
        prior=by.setdefault(x['path'],x)
        R.require(prior==x,'SOURCE_REVISION','conflicting original members')
    R.require(by.get(TARGET)==BASELINE and by.get(SOURCE)==revision['mappings'][0]['source_ref'],
              'SOURCE_REVISION','original and revision source must both be approved inputs')
    jobs=[(x,x) for name,x in by.items() if name!=TARGET]
    jobs.append((BASELINE,{**BASELINE,'path':BASELINE_CONTEXT}))
    jobs.append((revision['mappings'][0]['source_ref'],effective_ref(revision)))
    targets=[dst['path'] for _,dst in jobs]
    R.require(len(set(targets))==len(targets),'SOURCE_REVISION','duplicate projected target')
    return jobs
