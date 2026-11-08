"""冻结M制品及具名不可变输入；不把活动E树加入M的修改白名单。"""
from pathlib import Path
import json,hashlib,zipfile
ROOT=Path(__file__).resolve().parents[3]
DEST=ROOT/'releases/platform-engine-source-0.32.0rc1-verifier2'
def sha(v):return hashlib.sha256(v).hexdigest()
def encoded(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf8')
def main():
    DEST.mkdir(parents=True,exist_ok=False)
    names=['Run-Semantic-Acceptance.cmd','pyproject.toml','src/product_console/__init__.py','tests/verification/workspace_acceptance.py',
        'src/product_console/security/native_tool.py','src/product_console/security/native_tasks.py',
        'src/product_console/security/native_adapter.py','src/product_console/security/native_candidate.py',
        'src/product_console/security/native_container.py','src/product_console/security/native_reader.py',
        'src/product_console/security/project_analysis.py','src/product_console/security/engine_integration.py',
        'src/product_console/security/routes.py','apps/frontend/src/security/NativeTasks.jsx',
        'apps/frontend/src/security/native-selection-state.mjs','apps/frontend/build-meta.json',
        'src/product_console/static/security.js','src/product_console/static/security.css',
        'tools/native_i2_v1/worker.py','tools/ops/d120_safe_cache_cleanup.ps1','config/security-native-candidates.json']
    names += [p.relative_to(ROOT).as_posix() for p in (ROOT/'tests/verification/d120').glob('*') if p.is_file()]
    rows=[]
    with zipfile.ZipFile(DEST/'M-increment.zip','x',compression=zipfile.ZIP_DEFLATED) as z:
        for name in sorted(set(names)):
            raw=(ROOT/name).read_bytes();rows.append({'path':name,'bytes':len(raw),'sha256':sha(raw)});z.writestr(name,raw)
    externals=[]
    for name in ('runtime/d120/i2-source-20261105-v1/frozen-inputs.json',
        'runtime/security/native-engine/v1/compositions/d120-i2-r1/composition-manifest.json',
        'runtime/d119/i2-integration-20261105-v1/candidate/composition-manifest.json',
        'runtime/security/native-engine/v1/installation.json','交付文档/引擎窗口/E0007_I2/manifest.json',
        '交付文档/引擎窗口/E0007_I2/source.zip'):
        raw=(ROOT/name).read_bytes();externals.append({'path':name,'bytes':len(raw),'sha256':sha(raw)})
    manifest={'schema':'workspace-layout-release/1','version':'0.32.0rc1','files':rows,'external_inputs':externals,
        'source_execution':False,'model_calls':0,'production_admission':False,
        'notice':'M完整源码接线增量；不替换D112安装，效果以本轮实际回执为准。'}
    raw=encoded(manifest)
    with (DEST/'manifest.json').open('xb') as f:f.write(raw)
    print(json.dumps({'manifest':str(DEST/'manifest.json'),'sha256':sha(raw),'M_files':len(rows)},ensure_ascii=False))
if __name__=='__main__':main()
