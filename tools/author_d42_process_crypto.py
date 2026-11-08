"""Author/freeze D42 files only. Never imports product, models or test modules."""
from pathlib import Path
from datetime import datetime, timezone
import argparse, ast, copy, hashlib, json, uuid

ROOT = Path(__file__).resolve().parents[1]
BASE = '实施记录/D41_计划与引用基线_20261031.json'
BASE_SHA = '4b78bc1e68abd79fae6496e64a2c7c4cafa63f67529692c9d910b060d1f5fc0c'
PLAN = '规划/冻结计划/D41_process_crypto_revision_v1.json'
PLAN_SHA = '2b3397f5f99fcb23da66c9f7fe333ef192b0257850c812339702b4d71c24efee'
PACK = 'python-process-crypto/0.1.0-rc1'
PF = ROOT / 'rules' / PACK
CF = ROOT / 'calibration/security-baseline-v1'
BINDING = '规划/冻结计划/D42_process_crypto_artifact_binding_v1.json'
IDS = ['PY.PROCESS.SHELL-ARGV-002','PY.PROCESS.MODELED-FLOW-003','PY.CRYPTO.HASHLIB-NEW-002']

def sha(p):
    h=hashlib.sha256()
    with Path(p).open('rb') as s:
        for b in iter(lambda:s.read(1024*1024),b''):h.update(b)
    return h.hexdigest()
def read(p):return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def encode(v):return (json.dumps(v,ensure_ascii=False,sort_keys=True,indent=2)+'\n').encode('utf-8')
def put(p,v):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as s:s.write(v if isinstance(v,bytes) else encode(v))
def ref(p):
    p=Path(p);return {'path':p.relative_to(ROOT).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)}
def require(ok,why):
    if not ok:raise ValueError(why)
def folder():return Path((ROOT/'_work/d42_current.txt').read_text(encoding='utf-8').strip())
def bootstrap():
    require(sha(ROOT/BASE)==BASE_SHA and sha(ROOT/PLAN)==PLAN_SHA,'PREVIOUS_PINS')
    f=ROOT/'runtime/d42/authoring'/('artifacts-'+datetime.now().strftime('%Y%m%d-%H%M%S')+'-'+uuid.uuid4().hex[:8]);f.mkdir(parents=True)
    base=read(ROOT/BASE)
    for r in base['files']:
        require(ref(ROOT/r['path'])==r,'PRIOR_CHANGED:'+r['path']);put(f/'before/source'/r['path'],(ROOT/r['path']).read_bytes())
    put(f/'before/source-manifest.json',base['files'])
    old=[]
    for prefix in ('runtime/security','runtime/d34/acceptance','runtime/d35/review','runtime/d36','runtime/d37','runtime/d38',
                   'runtime/d39','runtime/d40','runtime/d41','tools/security-engines','rules','calibration','releases'):
        old.extend(ref(p) for p in sorted((ROOT/prefix).rglob('*')) if p.is_file())
    put(f/'before/originals.json',old)
    put(f/'before/verified.json',{'old_files':len(old),'references':len(base['files']),'prior_baseline_sha256':BASE_SHA})
    (ROOT/'_work/d42_current.txt').write_text(str(f),encoding='utf-8');print({'folder':str(f),'old_files':len(old)})

def author():
    require(sha(ROOT/PLAN)==PLAN_SHA,'D41_PLAN_CHANGED')
    plan=read(ROOT/PLAN);old=ROOT/'rules/python-sql-flow/0.1.0-rc1'
    PF.mkdir(parents=True,exist_ok=False)
    for src,dst in [('rules.json','sql.json'),('baseline.json','baseline.json'),('LICENSE','LICENSE')]:
        put(PF/dst,(old/src).read_bytes())
    for p in (old/'references').iterdir():
        if p.is_file():put(PF/'references'/p.name,p.read_bytes())
    put(PF/'NOTICE',b'Project-authored new rules and models: Apache-2.0.\nLegacy baseline/SQL config bytes retained, not revised.\nOWASP reference sources remain GPL-3.0; CPython reference remains PSF-2.0.\nReference sources are data only, never executed or included as scan inputs.\n')
    pair=[('sh','-c'),('/bin/sh','-c'),('bash','-c'),('/bin/bash','-c'),('cmd.exe','/c')]
    propagators=[{'pattern':p,'from':fr,'to':'$TO'} for p,fr in [
        ('$TO = $LEFT + $RIGHT','$LEFT'),('$TO = $LEFT + $RIGHT','$RIGHT'),
        ('$TO = f"...{$FROM}..."','$FROM'),('$TO = $FMT.format(..., $FROM, ...)','$FROM'),
        ('$TO += $FROM','$FROM'),('$TO += f"...{$FROM}..."','$FROM')]]
    propagators.append({'patterns':[
        {'pattern':'$M = {}\n...\n$M[$K] = $FROM\n...\n$TO = $M[$K]'},
        {'pattern-not-inside':'$M = {}\n...\n$M[$K] = $FROM\n...\n$M[$K] = $OTHER\n...\n$TO = $M[$K]'},
        {'metavariable-regex':{'metavariable':'$K','regex':'^[\'\"][^\'\"]*[\'\"]$'}}],
        'from':'$FROM','to':'$TO'})
    # Finite element-specific models: never taint a whole collection.
    for count in (1,2,3):
        for removed in (0,1):
            for index in (0,1):
                source_position=index+removed
                if source_position>=count:continue
                lines=['$L = []']+['$L.append('+('$FROM' if i==source_position else '$V'+str(i))+')' for i in range(count)]
                if removed:lines.append('$L.pop(0)')
                lines.append('$TO = $L['+str(index)+']')
                propagators.append({'pattern':'\n'.join(lines),'from':'$FROM','to':'$TO'})
    sources=[{'pattern':'request.form.get(...)','exact':True},{'pattern':'flask.request.form.get(...)','exact':True}]
    argv_sinks=[]
    for executable,flag in pair:
        argv_sinks.append({'patterns':[{'pattern':'subprocess.run(['+json.dumps(executable)+', '+json.dumps(flag)+', $CMD], ...)'},
                                         {'focus-metavariable':'$CMD'}],'exact':True})
        argv_sinks.append({'patterns':[{'pattern':'$A = []\n$A.append('+json.dumps(executable)+')\n$A.append('+json.dumps(flag)+')\n$A.append($CMD)\n...\nsubprocess.run($A, ...)'},
                                         {'focus-metavariable':'$CMD'}],'exact':True})
        if executable in ('sh','/bin/sh','bash','/bin/bash'):
            # The POSIX else branch of a platform choice is explicit. The other
            # branch is not treated as evidence of valid Windows semantics.
            argv_sinks.append({'patterns':[{'pattern':'$A = []\nif $COND:\n    ...\nelse:\n    $A.append('+json.dumps(executable)+')\n    $A.append('+json.dumps(flag)+')\n$A.append($CMD)\n...\nsubprocess.run($A, ...)'},
                                             {'focus-metavariable':'$CMD'}],'exact':True})
    new=[]
    for ident,sinks in [(IDS[0],argv_sinks),(IDS[1],[{'patterns':[{'pattern':'subprocess.run($CMD, ..., shell=True, ...)'},{'focus-metavariable':'$CMD'}],'exact':True}])]:
        new.append({'id':ident,'languages':['python'],'min-version':'1.179.0','max-version':'1.179.0','severity':'WARNING',
            'message':'请求来源可能进入命令解释上下文；仅为有界同函数源码候选，需核对真实路径与模型范围。',
            'mode':'taint','options':{'taint_assume_safe_functions':True,'taint_only_propagate_through_assignments':True},
            'metadata':{'cwe':['CWE-78'],'license':'Apache-2.0','model_version':PACK,'classification':'candidate_only','validation':'not_executed'},
            'pattern-sources':copy.deepcopy(sources),
            'pattern-propagators':copy.deepcopy([p for p in propagators
                if (ident==IDS[0] and '$M = {}' not in str(p)) or (ident==IDS[1] and '$L = []' not in str(p))]),
            'pattern-sinks':sinks})
    new.append({'id':IDS[2],'languages':['python'],'min-version':'1.179.0','max-version':'1.179.0','severity':'WARNING',
        'message':'通用摘要构造器选择旧算法；保留usedforsecurity及用途上下文，不自动认定可利用问题。',
        'metadata':{'cwe':['CWE-328'],'license':'Apache-2.0','model_version':PACK,'classification':'candidate_only','validation':'not_executed'},
        'pattern-either':[{'pattern':'hashlib.new('+json.dumps(a)+', ...)'} for a in ('md5','sha1')]+
                         [{'pattern':'hashlib.new(name='+json.dumps(a)+', ...)'} for a in ('md5','sha1')]})
    put(PF/'rules.json',{'rules':new})
    proc_prefix='from flask import request\nimport subprocess\n\ndef fixture():\n    value = request.form.get("fixture-value")\n'
    process={
        'p01':['command = f"echo {value}"','subprocess.run(["sh", "-c", command], capture_output=True)'],
        'p02':['items = []','items.append("constant-a")','items.append(value)','items.append("constant-b")','items.pop(0)','picked = items[0]',
               'command = f"echo {picked}"','args = []','args.append("sh")','args.append("-c")','args.append(command)','subprocess.run(args, capture_output=True)'],
        'p03':['mapping = {}','mapping["entry"] = value','picked = mapping["entry"]','command = ""','command += f"echo {picked}"','subprocess.run(command, shell=True, capture_output=True)'],
        'p04':['picked = value','command = ""','command += f"echo {picked}"','subprocess.run(command, shell=True, capture_output=True)'],
        'p05':['mapping = {}','mapping["entry"] = value','picked = mapping["entry"]','command = f"echo {picked}"','subprocess.run(command, shell=True, capture_output=True)'],
        'p06':['picked = value','command = f"echo {picked}"','subprocess.run(command, shell=True, capture_output=True)'],
        'n01':['subprocess.run(["/usr/bin/printf", "%s", value], capture_output=True)'],
        'n02':['subprocess.run(["sh", "-c", "echo fixture"], capture_output=True)'],
        'n03':['mapping = {}','mapping["external"] = value','mapping["constant"] = "fixture"','picked = mapping["constant"]','command = f"echo {picked}"','subprocess.run(command, shell=True, capture_output=True)'],
        'n04':['mapping = {}','mapping["entry"] = value','mapping["entry"] = "fixture"','picked = mapping["entry"]','command = f"echo {picked}"','subprocess.run(command, shell=True, capture_output=True)'],
        'n05':['items = []','items.append("constant-a")','items.append(value)','items.append("constant-b")','items.pop(0)','picked = items[1]','command = f"echo {picked}"','subprocess.run(["sh", "-c", command], capture_output=True)'],
        'n06':['subprocess.run(["/usr/bin/printf", "%s", value], shell=False, capture_output=True)'],
        'n07':['discarded = value','command = "echo fixture"','subprocess.run(command, shell=True, capture_output=True)'],
        'n08':['subprocess.run(["sh", "/fixture/script.txt", value], capture_output=True)'],
    }
    crypto={'p07':'hashlib.new("md5")','p08':'hashlib.new("sha1")','p09':'hashlib.new(name="md5")',
            'p10':'hashlib.new("md5", usedforsecurity=False)','n09':'hashlib.new("sha256")','n10':'hashlib.new("sha384")',
            'n11':'hashlib.new("sha512")','n12':'hashlib.new("sha3_256")','n13':'other.new("md5")'}
    semantic=read(ROOT/'规划/冻结计划/D41_process_crypto_models_v1.json')
    rows=[]
    for m in semantic['models']:
        ident=m['id'].removeprefix('d41-');path=CF/'d42-models'/(ident+'.py')
        header='# Static model data only; never import or execute. No application or entry point.\n'
        if ident in process:
            body=header+proc_prefix+'\n'.join('    '+line for line in process[ident])+'\n'
        elif ident in crypto:
            body=header+'import hashlib\n\ndef fixture(other=None):\n    digest = '+crypto[ident]+'\n    return digest\n'
        else:
            body=header+'def fixture():\n    # hashlib.new("md5") is only text.\n    return \'hashlib.new("md5")\'\n'
        put(path,body.encode('utf-8'))
        sink=next((i for i,line in reversed(list(enumerate(body.splitlines(),1))) if 'subprocess.run' in line or 'digest =' in line),len(body.splitlines()))
        # The argv append focus may be before run; bind that same statement
        # range, without expanding to a different function or another case.
        start=next((i for i,line in enumerate(body.splitlines(),1) if 'args.append(command)' in line),sink)
        rows.append({'id':m['id'],'path':'d42-models/'+path.name,'source':ref(path),
            'expected':m['expected_candidate'],'rule_ids':m['eligible_new_rule_ids'],'start_line':start,'end_line':sink,
            'stratum':'declared-process-crypto-models','reason':m['description'],
            'expected_source':{'kind':'predeclared-model-contract','model_version':PACK,
                'contract_path':'规划/冻结计划/D41_process_crypto_models_v1.json','contract_sha256':sha(ROOT/'规划/冻结计划/D41_process_crypto_models_v1.json')}})
    contract={'schema':'process-crypto-model-contract/v1','D41_plan_sha256':PLAN_SHA,'validation':'written_not_executed',
        'semantics_contract':ref(ROOT/'规划/冻结计划/D41_process_crypto_models_v1.json'),
        'rule_scope':plan['rule_scope'],'cases':rows,'ablation_ids':semantic['ablation']['ids'],
        'trace_requirement':'engine original trace only; modeled origin is a rule/source association, never a synthetic trace',
        'negative_boundaries':'different literal key, overwritten constant, selected list constant, native argv, unrelated constructor, textual mentions',
        'limitations':plan['coverage_gaps']}
    put(PF/'model-contract.json',contract)
    old_manifest=read(old/'manifest.json')
    metadata=[]
    for ident,cwe,model,lim in [(IDS[0],'CWE-78','Flask form → bounded element/string flow → explicit interpreter argv command',
                                  'Only listed interpreter/flag pairs and finite local list shapes; Windows execution not verified.'),
                                 (IDS[1],'CWE-78','Flask form → same-key single-write dictionary / explicit string flow → subprocess.run shell=True',
                                  'No aliases/dynamic keys/multi-write/loops/cross-function guarantee.'),
                                 (IDS[2],'CWE-328','hashlib.new literal md5/sha1 positional or name keyword',
                                  'Weak-algorithm API candidate; non-security use remains possible; no taint requirement.')]:
        metadata.append({'id':ident,'cwe':cwe,'language':'python','model':model,'limitation':lim,'review_required':True,
                         'config':'rules.json','trace_required':ident!=IDS[2]})
    for row in old_manifest['rules']:
        item=copy.deepcopy(row);item['config']='sql.json' if item['id'] in old_manifest['new_rule_ids'] else 'baseline.json'
        item['trace_required']=item['id'] in {'PY.SQL.DYNAMIC-001','PY.PROCESS.SHELL-001','JS.NOSQL.INPUT-001','JS.PROCESS.SHELL-001',*old_manifest['new_rule_ids']}
        metadata.append(item)
    files=[{'path':name,'bytes':(PF/name).stat().st_size,'sha256':sha(PF/name)} for name in ('rules.json','sql.json','baseline.json')]
    references=[{'path':p.relative_to(PF).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)} for p in sorted(PF.rglob('*')) if p.is_file() and p.name not in {'rules.json','sql.json','baseline.json'}]
    put(PF/'manifest.json',{'schema':'security-rule-pack/v3','id':PACK,'default':False,'engine_version':'1.179.0',
        'new_rule_ids':IDS,'languages':['python','javascript'],'files':files,'reference_files':references,'rules':metadata,
        'origin':'project-authored 3 rules; byte-identical frozen SQL2 and baseline8 retained',
        'validation':'written_not_executed','limitations':plan['coverage_gaps']})
    pack_sha=sha(PF/'manifest.json')
    upstream=read(CF/'d36-sql-regression.json');sql_models=read(CF/'d36-sql-models.json')
    references=[ref(ROOT/PLAN),ref(ROOT/'规划/冻结计划/D41_process_crypto_models_v1.json'),ref(PF/'model-contract.json')]
    def dataset(ident,name,cases,entries,origins,strata,configs,refs):
        return {'schema':'security-calibration-dataset/v1','id':ident,'name':name,'version':'1.0.0','engine':'semgrep-ce',
            'expected_rule_pack_sha256':pack_sha,'scope':'fixed-source-candidates-not-runtime-execution','source_files':entries,
            'file_origins':origins,'reference_files':refs,'cases':cases,'strata':strata,'references':[{'kind':'D41 frozen plan','sha256':PLAN_SHA}],
            'selection':{'active_configs':configs,'not_unbiased_sample':True},'limitations':plan['coverage_gaps']}
    sources=[{'path':x['path'],'bytes':x['source']['bytes'],'sha256':x['source']['sha256']} for x in rows]
    origins={x['path']:{'local_path':x['source']['path'],'license':'Apache-2.0','kind':'project-authored-model'} for x in rows}
    models=dataset('python-process-crypto-models-v1','进程/摘要新24语义模型',
        [{k:v for k,v in row.items() if k!='source'} for row in rows],sources,origins,
        [{'id':'declared-process-crypto-models','name':'预先声明模型10正/14正常；不是独立漏洞真值'}],['rules.json'],references)
    focus_ids={c['path'] for c in plan['datasets_planned_not_registered'][1]['cases']}
    focus=dataset('owasp-python-process-crypto-eight-v1','原上游进程/摘要8单元',plan['datasets_planned_not_registered'][1]['cases'],
        [x for x in upstream['source_files'] if x['path'] in focus_ids],{k:v for k,v in upstream['file_origins'].items() if k in focus_ids},
        [s for s in upstream['strata'] if s['id']=='owasp-upstream-labels'],['rules.json','baseline.json'],upstream['reference_files']+references)
    compat=copy.deepcopy(sql_models);compat.update(id='python-process-crypto-sql-compat-v1',name='D37新增SQL16兼容',
        expected_rule_pack_sha256=pack_sha,selection={'active_configs':['rules.json','sql.json'],'not_unbiased_sample':True})
    compat['reference_files']=compat['reference_files']+references
    regression=copy.deepcopy(upstream);regression.update(id='python-process-crypto-regression-v1',name='原28单元进程/摘要累计回归',
        expected_rule_pack_sha256=pack_sha,cases=plan['datasets_planned_not_registered'][3]['cases'],
        selection={'active_configs':['rules.json','sql.json','baseline.json'],'not_unbiased_sample':True})
    regression['reference_files']=regression['reference_files']+references
    pin={}
    for filename,data in [('d42-process-crypto-models.json',models),('d42-process-crypto-eight.json',focus),
                           ('d42-process-crypto-sql-compat.json',compat),('d42-process-crypto-regression.json',regression)]:
        put(CF/filename,data);pin[data['id']]=[filename,sha(CF/filename)]
    ablation=[x for x in rows if x['id'] in semantic['ablation']['ids']]
    put(ROOT/'规划/冻结计划/D42_process_crypto_ablation_inputs_v1.json',{
        'schema':'d42-ablation-inputs/v1','D41_plan_sha256':PLAN_SHA,'execution_authorized':False,
        'config':ref(ROOT/'rules/security-baseline/0.1.0/rules.json'),
        'inputs':[x['source'] for x in ablation],'cases':[{k:v for k,v in x.items() if k!='source'} for x in ablation],
        'purpose':'old-baseline four-model diagnosis, not accuracy scoring; no application/source execution'})
    put(folder()/'authored-identities.json',{'pack_sha256':pack_sha,'datasets':pin,'models':rows})
    print({'pack_sha256':pack_sha,'models':len(rows),'datasets':pin})

def refresh_identity():
    """Keep unfrozen draft bytes, narrow shared models, then refresh new-only identities."""
    f=folder();draft=f/'unfrozen-draft-1'
    paths=[PF/'rules.json',PF/'manifest.json']+list(CF.glob('d42-process-crypto-*.json'))
    for p in paths:put(draft/p.relative_to(ROOT),p.read_bytes())
    rules=read(PF/'rules.json')
    for rule in rules['rules'][:2]:
        rule['pattern-propagators']=[p for p in rule['pattern-propagators']
            if (rule['id']==IDS[0] and '$M = {}' not in str(p)) or (rule['id']==IDS[1] and '$L = []' not in str(p))]
    (PF/'rules.json').write_bytes(encode(rules))
    manifest=read(PF/'manifest.json')
    for row in manifest['files']:
        p=PF/row['path'];row.update(bytes=p.stat().st_size,sha256=sha(p))
    (PF/'manifest.json').write_bytes(encode(manifest));pack_sha=sha(PF/'manifest.json');pins={}
    for p in sorted(CF.glob('d42-process-crypto-*.json')):
        data=read(p);data['expected_rule_pack_sha256']=pack_sha;p.write_bytes(encode(data))
        pins[data['id']]=[p.name,sha(p)]
    put(f/'latest-identities.json',{'pack_sha256':pack_sha,'datasets':pins,'models':read(PF/'model-contract.json')['cases'],
        'revision':'unfrozen shared propagator models narrowed to their D41 per-rule scopes; no execution or failure'} )
    print({'pack_sha256':pack_sha,'datasets':pins})

ADAPTER_FILES=[
    'product_console/__init__.py','product_console/security/process_crypto_rule_pack.py',
    'product_console/security/adapters/process_crypto.py','product_console/security/process_crypto_evidence.py',
    'product_console/security/process_crypto_reader.py','product_console/security/semgrep_tasks.py',
    'product_console/security/calibration_datasets.py','product_console/security/calibrations.py',
    'product_console/security/routes.py','product_console/security/observation_readers.py',
    'product_console/security/findings.py','product_console/security/retests.py',
    'product_console/security/adapters/semgrep.py','product_console/security/sql_text_evidence.py',
    'product_console/security/semgrep_container.py','product_console/security/semgrep_tool.py',
    'frontend/src/security/SemgrepTasks.jsx','frontend/src/security/ProcessCryptoRuleSelection.jsx',
    'verification/test_d42_process_crypto.py',
]
ALLOWED_OLD_CHANGES={'DEVELOPMENT.md','规划/路线.md','product_console/__init__.py',
    'product_console/security/semgrep_tasks.py','product_console/security/calibration_datasets.py',
    'product_console/security/calibrations.py','product_console/security/routes.py',
    'product_console/security/observation_readers.py','product_console/security/findings.py',
    'product_console/security/retests.py','frontend/src/security/SemgrepTasks.jsx'}

def freeze_artifacts():
    require(sha(ROOT/PLAN)==PLAN_SHA,'D41_PLAN_CHANGED')
    f=folder();ids=read(f/'latest-identities.json');manifest=read(PF/'manifest.json')
    require(sha(PF/'manifest.json')==ids['pack_sha256'],'PACK_IDENTITY')
    for row in manifest['files']+manifest['reference_files']:
        p=PF/row['path'];require(p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'PACK_DRAFT_CHANGED')
    model_files=[ref(p) for p in sorted((CF/'d42-models').glob('*.py'))]
    adapter_files=[ref(ROOT/n) for n in sorted(ADAPTER_FILES)]
    adapter_tree=hashlib.sha256(encode(adapter_files)).hexdigest()
    model_tree=hashlib.sha256(encode(model_files)).hexdigest()
    dataset_rows=[]
    for ident,(filename,digest) in ids['datasets'].items():
        p=CF/filename;require(sha(p)==digest,'DATASET_DRAFT_CHANGED');d=read(p)
        dataset_rows.append({'id':ident,**ref(p),'units':len(d['cases']),
                             'source_files':len(d['source_files']),'positive':sum(x['expected'] for x in d['cases'])})
    test_source=(ROOT/'verification/test_d42_process_crypto.py').read_text(encoding='utf-8')
    methods=[line.strip().split('(')[0].split()[1] for line in test_source.splitlines() if line.startswith('    def test_')]
    bound={'schema':'d42-process-crypto-artifact-binding/v1','implementation_authorized':True,
        'authorization':'本轮用户明确允许按D41实现并冻结制品，禁止构建/启停/检查/目标应用。',
        'execution_authorized':False,'execution_enabled':False,'engine_syntax_validated':False,
        'new_product_source_version':'0.25.0rc1','last_verified_runtime_version':'0.24.0rc3',
        'runtime_reobserved_this_round':False,'parent_plan':{'path':PLAN,'sha256':PLAN_SHA},
        'rule_pack':{'id':PACK,**ref(PF/'manifest.json')},
        'rule_configs':[ref(PF/x) for x in ('rules.json','sql.json','baseline.json')],
        'model_contract':ref(PF/'model-contract.json'),'model_files':model_files,'models_tree_sha256':model_tree,
        'adapter_files':adapter_files,'adapter_tree_sha256':adapter_tree,
        'tree_hash_algorithm':'SHA256 of UTF-8 sorted-key indent=2 JSON file-ref array plus LF; see authoring tool encode()',
        'pin_bootstrap_note':'process_crypto_pins.py contains this binding hash and is therefore outside the self-referential adapter tree; its actual bytes are pinned in the separate D42 source baseline.',
        'datasets':dataset_rows,'diagnostic_inputs_manifest':ref(ROOT/'规划/冻结计划/D42_process_crypto_ablation_inputs_v1.json'),
        'engineering_cases':{'path':'verification/test_d42_process_crypto.py','count':len(methods),'names':methods,'executed':False},
        'authoring_tool':ref(ROOT/'tools/author_d42_process_crypto.py'),
        'next_approval_required':'separately name A0/A1/A2 and necessary build/start; no B/C/D inheritance',
        'documentary_record_not_runtime_admission_token':True}
    put(ROOT/BINDING,bound);binding_sha=sha(ROOT/BINDING)
    pins=('"""D42 byte identities, not execution approval or validation scores."""\n'
          'PACK_SHA256 = '+repr(ids['pack_sha256'])+'\nBINDING_SHA256 = '+repr(binding_sha)+'\n'
          'DATASET_PINS = '+repr({k:tuple(v) for k,v in ids['datasets'].items()})+'\n')
    put(ROOT/'product_console/security/process_crypto_pins.py',pins.encode('utf-8'))
    output={'binding':ref(ROOT/BINDING),'rule_pack':ref(PF/'manifest.json'),'new_rules':ref(PF/'rules.json'),
        'model_contract':ref(PF/'model-contract.json'),'adapter_entrypoint':ref(ROOT/'product_console/security/adapters/process_crypto.py'),
        'models_tree_sha256':model_tree,'adapter_tree_sha256':adapter_tree,'models':len(model_files),
        'engineering_cases_authored_not_executed':len(methods),'pin_file':ref(ROOT/'product_console/security/process_crypto_pins.py')}
    put(f/'actual-artifact-identities.json',output);print(json.dumps(output,ensure_ascii=False))

def seal():
    f=folder();identity=read(f/'actual-artifact-identities.json');bound=read(ROOT/BINDING)
    require(ref(ROOT/BINDING)==identity['binding'] and sha(ROOT/PLAN)==PLAN_SHA,'FROZEN_BINDING_CHANGED')
    for row in bound['adapter_files']+bound['model_files']+bound['datasets']:
        p=ROOT/row['path'];require(p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'ACTUAL_BOUND_FILE_CHANGED')
    require(ref(ROOT/'product_console/security/process_crypto_pins.py')==identity['pin_file'],'PINS_CHANGED')
    for row in read(PF/'manifest.json')['files']+read(PF/'manifest.json')['reference_files']:
        p=PF/row['path'];require(p.stat().st_size==row['bytes'] and sha(p)==row['sha256'],'PACK_CHANGED_AFTER_FREEZE')
    old=read(f/'before/originals.json')
    for row in old:require(ref(ROOT/row['path'])==row,'OLD_ORIGINAL_CHANGED:'+row['path'])
    previous=read(f/'before/source-manifest.json');changed=[]
    for row in previous:
        if ref(ROOT/row['path'])!=row:
            require(row['path'] in ALLOWED_OLD_CHANGES,'UNPLANNED_SOURCE_CHANGE:'+row['path']);changed.append(row['path'])
    require(len((ROOT/'DEVELOPMENT.md').read_text(encoding='utf-8').splitlines())<=60,'MANUAL_LINE_BUDGET')
    # File/JSON consistency only: no product import, Python execution, tests,
    # Semgrep parsing, builds, API requests, database reads or process launch.
    modelds=read(CF/'d42-process-crypto-models.json')
    require(len(modelds['cases'])==24 and sum(x['expected'] for x in modelds['cases'])==10,'FIXED_MODEL_COUNTS')
    before=read(CF/'d36-sql-regression.json');after=read(CF/'d42-process-crypto-regression.json')
    require(before['source_files']==after['source_files'],'ORIGINAL28_SOURCE_BYTES')
    for a,b in zip(before['cases'],after['cases']):
        require({k:v for k,v in a.items() if k!='rule_ids'}=={k:v for k,v in b.items() if k!='rule_ids'}
                and set(a['rule_ids'])<=set(b['rule_ids']),'ORIGINAL28_ORACLE')
    summary={'schema':'d42-authoring-summary/v1','source_version':'0.25.0rc1','last_verified_runtime_version':'0.24.0rc3',
        'runtime_reobserved':False,'implementation_written':True,'acceptance':'not_executed',
        'actual_artifact_binding_sha256':identity['binding']['sha256'],'rule_pack_sha256':identity['rule_pack']['sha256'],
        'model_files':24,'positive_model_expectations':10,'normal_model_expectations':14,
        'engineering_cases_authored_not_executed':bound['engineering_cases']['count'],
        'old_files_unchanged':len(old),'previous_reference_files':len(previous),'changed_old_source_documents':changed,
        'checks':{'metadata_and_file_hash_consistency_only':True,'python_or_rule_syntax_execution':False},
        'actions':{'build':0,'platform_lifecycle':0,'new_engine_or_target_check':0,'tests':0,'target_application':0,
                   'new_evaluation':0,'old_rule_or_result_edits':0},
        'execution_authorized':False,'human_person_days':None,'sealed_utc':datetime.now(timezone.utc).isoformat()}
    put(f/'summary.json',summary)
    new_names={p.relative_to(ROOT).as_posix() for p in PF.rglob('*') if p.is_file()}
    new_names|={p.relative_to(ROOT).as_posix() for p in (CF/'d42-models').glob('*.py')}
    new_names|={p.relative_to(ROOT).as_posix() for p in CF.glob('d42-process-crypto-*.json')}
    new_names|=set(ADAPTER_FILES)|{'product_console/security/process_crypto_pins.py','tools/author_d42_process_crypto.py',BINDING,
        '规划/冻结计划/D42_process_crypto_ablation_inputs_v1.json','实施记录/D42_进程摘要新包任务卡.md',
        '实施记录/D42_进程摘要新包实现与摘要冻结记录_20261031.md','交付文档/D42_新包摘要确认与下一步.md'}
    names={x['path'] for x in previous}|new_names
    baseline=ROOT/'实施记录/D42_rc1_源码与制品基线_20261031.json'
    put(baseline,{'schema':'d42-source-and-artifact-baseline/v1','product_source_version':'0.25.0rc1',
        'built_or_deployed':False,'execution_authorized':False,'prior_baseline':{'path':BASE,'sha256':BASE_SHA},
        'actual_artifact_binding_sha256':identity['binding']['sha256'],'allowed_old_changes':sorted(ALLOWED_OLD_CHANGES),
        'old_files_unchanged':len(old),'summary_sha256':sha(f/'summary.json'),'files':[ref(ROOT/n) for n in sorted(names)]})
    index=[{'path':p.relative_to(f).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)} for p in sorted(f.rglob('*')) if p.is_file()]
    put(f/'evidence-index.json',{'schema':'d42-authoring-evidence-index/v1','private_local_not_customer_export':True,
                              'source_baseline_sha256':sha(baseline),'files':index})
    print(json.dumps({'authored_not_run':True,'old_files_unchanged':len(old),'source_reference_files':len(names),
                      'actual_artifact_binding_sha256':identity['binding']['sha256'],'baseline_sha256':sha(baseline)},ensure_ascii=False))

if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('action',choices=['bootstrap','author','refresh','freeze','seal']);args=a.parse_args()
    {'bootstrap':bootstrap,'author':author,'refresh':refresh_identity,'freeze':freeze_artifacts,'seal':seal}[args.action]()
