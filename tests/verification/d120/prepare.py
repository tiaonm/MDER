"""准确I2与M入口另版物料化；不执行目标、分析器或Docker。"""
from pathlib import Path
import hashlib, json, runpy, sys
ROOT = Path(__file__).resolve().parents[3]
HOME = ROOT / 'runtime/d120/i2-source-20261105-v1'
PARENT = ROOT / 'runtime/d119/i2-integration-20261105-v1/candidate'
DEST = ROOT / 'runtime/security/native-engine/v1/compositions/d120-i2-r1'
PARENT_SHA = '7f78333a20335ce8e57256d11ab5ac055cb0eae1fbe4ff372363bd46fc22efd9'
PACK = 'e-development-mechanisms/0.1.0-rc1'
WORKSPACE = hashlib.sha256(str(HOME / 'platform-workspace').casefold().encode()).hexdigest()
def encoded(v): return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf8')
def sha(v): return hashlib.sha256(v).hexdigest()
def put(p,v):
    p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as f: f.write(v if type(v) is bytes else encoded(v))
def main():
    raw=(PARENT/'composition-manifest.json').read_bytes()
    if sha(raw)!=PARENT_SHA: raise ValueError('D119_PARENT_CHANGED')
    manifest=json.loads(raw); DEST.mkdir(parents=True,exist_ok=False)
    # 完整清单逐字节复制，不取活动E树，不继承旧包成绩。
    for row in manifest['files']:
        p=PARENT/row['path']
        if not p.resolve().is_relative_to(PARENT) or p.is_symlink(): raise ValueError('PARENT_PATH')
        member=p.read_bytes()
        if len(member)!=row['bytes'] or sha(member)!=row['sha256']: raise ValueError('PARENT_MEMBER_CHANGED')
        put(DEST/row['path'],member)
    sys.path.insert(0,str(PARENT))
    ns=runpy.run_path(str(PARENT/'security_engine/development/catalogue.py'))
    rules,models=ns['documents']()
    if rules['id']+'/'+rules['version']!=PACK or len(rules['rules'])!=3 or len(models['models'])!=17: raise ValueError('PACKAGE_CHANGED')
    put(DEST/'rules'/PACK/'rules.json',rules); put(DEST/'rules'/PACK/'models.json',models)
    put(DEST/'tools/native_i2_v1/worker.py',(ROOT/'tools/native_i2_v1/worker.py').read_bytes())
    manifest.update(version='m-d120-e0007-i2-source-r1',rule_pack=PACK,parent_composition_sha256=PARENT_SHA)
    manifest['files']=[{'path':p.relative_to(DEST).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p.read_bytes())} for p in sorted(DEST.rglob('*')) if p.is_file()]
    put(DEST/'composition-manifest.json',manifest)
    old=json.loads((ROOT/'runtime/security/native-engine/v1/installation.json').read_bytes())
    row={'revision':'e0007-i2','composition_path':DEST.relative_to(ROOT).as_posix(),'composition_sha256':sha(encoded(manifest)),
         'rule_pack':PACK,'rule_pack_sha256':sha(encoded(rules)),'model_pack_sha256':sha(encoded(models)),
         'image_id':old['image_id'],'docker_sha256':old['docker_sha256'],'engineering_workspaces':[WORKSPACE],
         'worker_path':'tools/native_i2_v1/worker.py','admission':'engineering_only'}
    put(ROOT/'config/security-native-candidates.json',{'schema':'security-native-candidates/1','candidates':{'e0007-i2':row}})
    p=DEST/'verification/security_engine_v2/e0007/native_cases.json'; raw=p.read_bytes(); cases=json.loads(raw)
    if len(cases['cases'])!=15 or sum(len(r['files']) for r in cases['cases'])!=21: raise ValueError('NATIVE_CASES_CHANGED')
    put(HOME/'frozen-inputs.json',{'schema':'d120-i2-frozen-inputs/1','candidate':row,
        'case_material':{'path':p.relative_to(ROOT).as_posix(),'bytes':len(raw),'sha256':sha(raw)},
        'expected_rules':[{'id':r['id'],'rules':r['expected_rules'],'basis':r['expected_basis']} for r in cases['cases']],
        'budget':{'native_cases':15,'platform_source_controls':2,'docker_commands_maximum':500,'image_builds':0,
                  'host_minimum_bytes':4294967296,'linux_minimum_bytes':2147483648,'file_deadline_ms':5000,'disk_reserve_bytes':2147483648},
        'independent_holdout':False,'source_execution':False,'model_calls':0,'production_admission':False})
    print(json.dumps({'candidate':row,'cases':15,'files':21},ensure_ascii=False))
if __name__=='__main__': main()
