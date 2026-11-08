"""I3同范围修订的实际M绑定；保留rc2原件、单文件E增量和原预期。"""
from pathlib import Path
import json
import sys

ROOT = Path(__file__).resolve().parents[3]
for part in ('src','tools/maintenance','tests'):
    sys.path.insert(0,str(ROOT/part))
from product_console.security import contracts as c
from verification.d126.freeze import ref,put
from version_store import VersionStore


def main():
    home=ROOT/'runtime/d127';parent=ROOT/'runtime/d126/actual-binding-r2.json'
    previous=json.loads(parent.read_bytes());scope=json.loads((home/'frozen-inputs.json').read_bytes())
    names={r['path'] for r in previous['files']}
    names.update(p.relative_to(ROOT).as_posix() for p in (ROOT/'tests/verification/d127').glob('*')
                 if p.is_file() and p.suffix in ('.py','.mjs'))
    names.update('src/product_console/static/'+name for name in ('materials.js','materials.css','materials.js.LEGAL.txt'))
    files=[ref(ROOT/name) for name in sorted(names)]
    inputs={r['path']:r for r in previous['inputs']}
    for p in (parent,home/'repair-inputs.json',home/'frozen-inputs.json',home/'grading-oracles.json',
              ROOT/'runtime/d126/run-20261105-211229-1befb5/result.json',
              ROOT/'runtime/d126/result-readback-20261105-01/cleanup-review-final.json'):
        inputs[p.relative_to(ROOT).as_posix()]=ref(p)
    for key in ('repair_manifest_ref','repair_archive_ref'):
        inputs[scope[key]['path']]=scope[key]
    for group in scope['groups']:
        p=ROOT/group['candidate']['composition_path']/'composition-manifest.json';inputs[p.relative_to(ROOT).as_posix()]=ref(p)
        inputs[group['material']['path']]=group['material']
    vault=VersionStore(ROOT/'runtime/maintenance/version-store')
    actual=vault.capture('platform-I3/0.34.0rc3',{r['path']:(ROOT/r['path']).read_bytes() for r in files},parent='platform-I3/0.34.0rc2')
    roles=vault.roles('platform-i3','platform-I3/0.34.0rc3',None,'platform-I3/before-D126')
    value={**previous,'version':'0.34.0rc3','files':files,'inputs':list(inputs.values()),'version_store':actual,
        'roles':roles,'parent_binding':ref(parent),'revision_reason':'M实参跨文件闭包/JUnit修正＋E0010准确形状缺口，原范围与预期不变。'}
    put(home/'actual-binding.json',value)
    put(ROOT/'releases/platform-engine-I3-0.34.0rc3/manifest.json',value)
    print(json.dumps({'files':len(files),'inputs':len(inputs),'sha256':c.digest(c.encoded(value)),'new_native_runs':0},ensure_ascii=False))


if __name__=='__main__':main()
