"""Frozen inside-image A1 rule validation only. Not executed during D46 freeze."""
from pathlib import Path
import argparse,base64,hashlib,json,subprocess,sys,time,traceback

def require(value,label):
    if not value:raise ValueError(label)

def load(path):
    def pairs(items):
        out={}
        for k,v in items:
            require(k not in out,'DUPLICATE_JSON_KEY');out[k]=v
        return out
    return json.loads(Path(path).read_bytes(),object_pairs_hook=pairs)

def filecheck(path,row):
    p=Path(path);raw=p.read_bytes()
    require(len(raw)==row['bytes'] and hashlib.sha256(raw).hexdigest()==row['sha256'],'INPUT_DIGEST:'+p.name)
    return raw

def run(lock):
    from semgrep import __VERSION__
    from semgrep.config_resolver import Config
    from semgrep.semgrep_core import SemgrepCore
    from ruamel.yaml import YAML
    require(__VERSION__=='1.179.0' and sys.version_info[:2]==(3,12),'FIXED_ENGINE_PYTHON_VERSION')
    require(lock['schema']=='d46-offline-a1-input-lock/v1','LOCK_SCHEMA')
    filecheck(__file__,lock['driver'])
    cfgs=lock['configs'];require([x['name'] for x in cfgs]==['rules.json','sql.json','baseline.json'],'ONLY_THREE_CONFIGS')
    require(sorted(p.name for p in Path('/rules').iterdir())==sorted(x['name'] for x in cfgs),'EXTRA_RULE_INPUT')
    cfg_paths=[];config_receipts=[]
    for row in cfgs:
        path=Path('/rules')/row['name'];filecheck(path,row);raw=load(path)
        require([x['id'] for x in raw['rules']]==row['rule_ids'],'RULE_IDS')
        config,errors=Config.from_config_list([str(path)],None,force_jsonschema=True)
        require(not errors and config.missed_rule_count==0,'CONFIG_SCHEMA_OR_FILTER_ERROR:'+row['name'])
        rules=config.get_rules(True)
        require(len(rules)==len(row['rule_ids']) and sorted(x.id for x in rules)==sorted(row['rule_ids']),'CONFIG_RULE_LOSS')
        cfg_paths.append(str(path));config_receipts.append({'name':row['name'],'rule_ids':[x.id for x in rules],'errors':0,'missed':0})
    merged,errors=Config.from_config_list(cfg_paths,None,force_jsonschema=True)
    require(not errors and merged.missed_rule_count==0 and len(merged.get_rules(True))==13,'EXACT_THIRTEEN_RULES')
    meta_path='/src/metachecks.yaml';filecheck(meta_path,lock['metachecks']);raw=load(meta_path)
    require(raw.get('missed')==0 and [x['id'] for x in raw['rules']]==lock['metachecks']['rule_ids'],'META_SNAPSHOT_OR_MISSED')
    meta,errors=Config.from_config_list([meta_path],None,force_jsonschema=True)
    meta_rules=meta.get_rules(True)
    require(not errors and meta.missed_rule_count==0 and len(meta_rules)==6 and sorted(x.id for x in meta_rules)==sorted(lock['metachecks']['rule_ids']),'EXACT_SIX_METACHECKS')
    # Same metacheck rule materialization and native -check_rules operation
    # as this version's CoreRunner; only its registry fetch is replaced by
    # explicit local, digest-checked input. No module or image is patched.
    normalized=Path('/tmp/d46-metachecks.yaml')
    with normalized.open('w',encoding='utf-8') as stream:YAML().dump({'rules':[x._raw for x in meta_rules]},stream)
    args=[SemgrepCore.executable_path(),'-json','-check_rules',str(normalized),*cfg_paths,'-j','1']
    print(json.dumps({'event':'native_core_intent','arguments':args,'config_count':3,'rules':13,'metachecks':6}),file=sys.stderr,flush=True)
    started=time.monotonic()
    try:
        native=subprocess.run(args,capture_output=True,timeout=240,check=False)
        rc=native.returncode;out=native.stdout;err=native.stderr;timed_out=False
    except subprocess.TimeoutExpired as exc:
        # subprocess.run kills and waits for its direct child before raising;
        # the outer isolated-container owner still confirms whole-resource exit.
        rc=None;out=exc.stdout or b'';err=exc.stderr or b'';timed_out=True
    require(len(out)<=16*1024*1024 and len(err)<=4*1024*1024,'NATIVE_CAPTURE_LIMIT')
    original={'stdout_base64':base64.b64encode(out).decode(),'stderr_base64':base64.b64encode(err).decode(),
        'stdout_sha256':hashlib.sha256(out).hexdigest(),'stderr_sha256':hashlib.sha256(err).hexdigest(),
        'exit_code':rc,'timed_out':timed_out,'seconds':time.monotonic()-started,'arguments':args}
    report={'schema':'d46-offline-a1-observation/v1','engine_version':__VERSION__,'config_receipts':config_receipts,
        'config_count':3,'rule_count':13,'metacheck_count':6,'core_invocations':1,'native_original':original,
        'normalized_metachecks_base64':base64.b64encode(normalized.read_bytes()).decode(),
        'passed':False,'target_source_units':0,'method':'local-full-schema-and-native-check_rules/v1'}
    try:
        value=json.loads(out)
        require(isinstance(value,dict) and type(value.get('errors')) is list and type(value.get('results')) is list,'NATIVE_JSON_SHAPE')
        report.update(native_errors=len(value['errors']),native_results=len(value['results']))
        report['passed']=rc==0 and not timed_out and not value['errors'] and not value['results']
    except Exception as exc:report['analysis_error']=type(exc).__name__+':'+str(exc)
    return report

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--lock',required=True);args=parser.parse_args()
    try:
        result=run(load(args.lock));print(json.dumps(result,sort_keys=True));return 0 if result['passed'] else 2
    except Exception:
        traceback.print_exc();print(json.dumps({'schema':'d46-offline-a1-observation/v1','passed':False,'status':'preflight_or_execution_unresolved','target_source_units':0}));return 2

if __name__=='__main__':sys.exit(main())
