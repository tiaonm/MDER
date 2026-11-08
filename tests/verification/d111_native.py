# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Real native acceptance helper, reuses production lifecycle (no target imports)."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
import json
from pathlib import Path
import sys
import threading
import uuid
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.append(str(working_path(ROOT, 'verification')))
from engine_protocol.rules import canonical, digest
from product_console.security.native_container import execute
from product_console.security.docker_cli import executable_sha
from product_console.local_projects import save_new

HOME = ROOT / 'runtime/d111/nosql-template-20261103-v1'


def run(label, composition_label, sources):
    import psutil
    if psutil.virtual_memory().available < 4294967296:
        raise RuntimeError('D111_NATIVE_RESOURCE_DEFERRED_BEFORE_ADMISSION')
    directory = HOME / label
    directory.mkdir(parents=True, exist_ok=False)
    (directory / 'job/source').mkdir(parents=True); (directory / 'control').mkdir()
    composition = ROOT / 'runtime/security/native-engine/v1/compositions' / composition_label
    composition_sha = digest((composition / 'composition-manifest.json').read_bytes())
    pack = json.loads((composition/'composition-manifest.json').read_bytes())['rule_pack']
    rule_pack = json.loads((composition / 'rules' / pack / 'rules.json').read_bytes())
    model_pack = json.loads((composition / 'rules' / pack / 'models.json').read_bytes())
    rows = []
    for path, raw in sorted(sources.items()):
        raw = raw.encode('utf8') if type(raw) is str else raw
        save_new(directory / 'job/source' / path, raw)
        rows.append({'path': path, 'bytes': len(raw), 'sha256': digest(raw), 'language': 'python' if path.endswith('.py') else 'javascript'})
    tid = 'st-' + uuid.uuid4().hex
    job = {'schema': 'se.rule_job/1', 'task_id': tid, 'workspace': '5f32a1881c97b9a2c8bde43261c948ac6419941cceb60df9f9c29a6ebf85dff0', 'snapshot_id': label,'project_id':str(uuid.uuid5(uuid.NAMESPACE_URL,'d111:authored:'+label)),
        'source_execution': False, 'files': rows, 'composition_sha256': composition_sha,
        'rule_pack_sha256': digest(rule_pack), 'model_pack_sha256': digest(model_pack),
        'selected_rules': [r['id'] for r in rule_pack['rules']]}
    save_new(directory / 'job/job.json', canonical(job))
    request = {'id': tid, 'workspace': job['workspace'], 'specification': {
        'composition_sha256': composition_sha, 'docker_sha256': executable_sha()}}
    save_new(directory / 'request.json', canonical(request))
    receipt = execute(ROOT, directory, composition, request, cancel=threading.Event())
    print(json.dumps({'label':label,'exit_code':receipt.get('exit_code'),'exited':receipt.get('exit_confirmed'),'removed':receipt.get('container_removed'),'error':receipt.get('error')},ensure_ascii=False))
    if receipt['error'] or receipt['stop_reason'] or not receipt['exit_confirmed']: return 1
    result = json.loads((directory / 'stdout.json').read_bytes())
    from product_console.security.native_adapter import validate_raw
    from product_console.security.native_tool import pack_version
    spec={k:job[k] for k in ('composition_sha256','rule_pack_sha256','model_pack_sha256','selected_rules','project_id')}
    spec.update(rule_pack=pack,adapter_version=pack_version(pack)[0],inputs=rows)
    validate_raw(result,spec,lambda entry:(directory/'job/source'/entry['path']).read_bytes(),
                 task_id=tid,workspace=job['workspace'],snapshot_id=label)
    save_new(directory/'raw-validation.json',canonical({'validated':True,'validator':'production native_adapter.validate_raw',
        'rule_pack':pack,'composition_sha256':composition_sha,'platform_task':False,'source_registration':False}))
    print(json.dumps({'observation_count':result['observation_count'],'analysis_state':result['analysis_state'],
        'files':len(result['coverage']), 'unparsed':[r for r in result['coverage']if r['state']in ('failed','not_run')]},ensure_ascii=False))
    return 0


def suite(label, composition):
    from d108_cases import cases as a
    from d109_cases import cases as b
    from d110_cases import cases as c
    from d111_cases import cases as d
    from d111_boundary_cases import cases as e, crossfile_cases as f
    oracle=a()+b()+c()+d()+e()+f()
    code=run(label,composition,{r['path']:r['text'] for r in oracle})
    if code:return code
    result=json.loads((HOME/label/'stdout.json').read_bytes())
    checks=[]
    for row in oracle:
        actual=sorted({r['rule_id']for r in result['observations']if r['source']['path']==row['path']})
        checks.append({'id':row['id'],'path':row['path'],'ok':actual==row['expected_rules'],'expected':row['expected_rules'],'actual':actual,
            'source_sha256':next(r['sha256']for r in result['coverage']if r['path']==row['path'])})
    save_new(HOME/label/'case-comparison.json',canonical({'oracle':'authored controls, not an independent real-project truth set','cases':checks}))
    print(json.dumps({'total':len(checks),'passed':sum(r['ok']for r in checks),'failed':[r for r in checks if not r['ok']]},ensure_ascii=False))
    return 0 if all(r['ok']for r in checks)else 1


if __name__ == '__main__':
    raise SystemExit(suite(sys.argv[1],sys.argv[2]))
