# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Real native acceptance helper, reuses production lifecycle (no target imports)."""
import json
from pathlib import Path
import sys
import threading
import uuid
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from engine_protocol.rules import canonical, digest
from product_console.security.native_container import execute
from product_console.security.docker_cli import executable_sha
from product_console.local_projects import save_new

HOME = ROOT / 'runtime/d108/rules-platform-20261103-v1'


def run(label, composition_label, sources):
    directory = HOME / label
    directory.mkdir(parents=True, exist_ok=False)
    (directory / 'job/source').mkdir(parents=True); (directory / 'control').mkdir()
    composition = ROOT / 'runtime/security/native-engine/v1/compositions' / composition_label
    composition_sha = digest((composition / 'composition-manifest.json').read_bytes())
    rule_pack = json.loads((composition / 'rules/native-source/0.1.0-rc1/rules.json').read_bytes())
    model_pack = json.loads((composition / 'rules/native-source/0.1.0-rc1/models.json').read_bytes())
    rows = []
    for path, raw in sorted(sources.items()):
        raw = raw.encode('utf8') if type(raw) is str else raw
        save_new(directory / 'job/source' / path, raw)
        rows.append({'path': path, 'bytes': len(raw), 'sha256': digest(raw), 'language': 'python' if path.endswith('.py') else 'javascript'})
    tid = 'st-' + uuid.uuid4().hex
    job = {'schema': 'se.rule_job/1', 'task_id': tid, 'workspace': 'd108.acceptance', 'snapshot_id': label,'project_id':'p.d108.authored-controls',
        'source_execution': False, 'files': rows, 'composition_sha256': composition_sha,
        'rule_pack_sha256': digest(rule_pack), 'model_pack_sha256': digest(model_pack),
        'selected_rules': [r['id'] for r in rule_pack['rules']]}
    save_new(directory / 'job/job.json', canonical(job))
    request = {'id': tid, 'workspace': job['workspace'], 'specification': {
        'composition_sha256': composition_sha, 'docker_sha256': executable_sha()}}
    save_new(directory / 'request.json', canonical(request))
    receipt = execute(ROOT, directory, composition, request, cancel=threading.Event())
    print(json.dumps({'label': label, 'receipt': receipt}, ensure_ascii=False))
    if receipt['error'] or receipt['stop_reason'] or not receipt['exit_confirmed']: return 1
    result = json.loads((directory / 'stdout.json').read_bytes())
    print(json.dumps({'observation_count':result['observation_count'],'analysis_state':result['analysis_state'],
        'files':len(result['coverage']), 'unparsed':[r for r in result['coverage']if r['state']in ('failed','not_run')]},ensure_ascii=False))
    return 0


def suite(label, composition):
    from d108_cases import cases
    oracle=cases()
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
    if len(sys.argv)>3 and sys.argv[3]=='suite':raise SystemExit(suite(sys.argv[1],sys.argv[2]))
    raise SystemExit(run(sys.argv[1], sys.argv[2], {
        'python_app.py': 'from flask import request\nimport sqlite3\ndb = sqlite3.connect("local.db")\ndef lookup():\n    name = request.args.get("name")\n    db.execute("SELECT name FROM entries WHERE name = " + name)\n',
        'javascript_app.js': 'const express = require("express");\nconst cp = require("node:child_process");\nconst app = express();\napp.get("/tools", (req, res) => { const item = req.query.item; cp.exec(item); });\n'}))
