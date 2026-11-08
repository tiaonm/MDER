# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Retained export demonstration; in-process fixtures, no sockets or target start."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from datetime import datetime, timezone
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[3]
KIT = ROOT / 'releases/d8-offline-0.1.0rc1'
os.environ['D8_OFFLINE_KIT'] = str(KIT)
spec = importlib.util.spec_from_file_location('delivery_gates_fixture', working_path(ROOT, 'verification/d8_lab/Test-DeliveryGates.py'))
fixtures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixtures)
batch = ROOT / 'runtime/d8/offline-fixtures' / (datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8])
batch.mkdir(parents=True, exist_ok=False)
rows = []
fixtures.ExportGates.setUpClass()
try:
    for label in ('V', 'I'):
        case = batch / ('input-' + label)
        shutil.copytree(fixtures.ExportGates.base, case)
        # This is a public synthetic evidence edit, never a target run.
        for path in case.rglob('*'):
            if path.is_file():
                raw = path.read_bytes()
                raw = raw.replace(b'offline-evidence-fixture', ('offline-export-' + label + '-' + batch.name).encode())
                path.write_bytes(raw)
        if label == 'I':
            p = case / 'original/inputs/profile.json'
            value = json.loads(p.read_bytes()); value['stage'] = 'four-case'; fixtures.write(p, value)
            p = case / 'original/scope.json'
            value = json.loads(p.read_bytes())
            value.update(sample_id='I', audit_delivery='withheld', profile_sha256=fixtures.e.sha((case/'original/inputs/profile.json').read_bytes()))
            fixtures.write(p, value)
            # Only this new, owned fixture copy omits the audit; the base is unchanged.
            (case/'original/session/audit.jsonl').unlink()
        for p in (case/'original/http').glob('*/observation.json'):
            value = json.loads(p.read_bytes()); body = p.parent/'body.bin'
            value['response'].update(body_sha256=fixtures.e.sha(body.read_bytes()), body_bytes=body.stat().st_size)
            fixtures.write(p, value)
        fixtures.ExportGates.seal(case)
        p = case/'closure.json'; value = json.loads(p.read_bytes())
        now = datetime.now(timezone.utc).isoformat()
        value.update(finished_at=now, attempts=[{**a, 'at':now} for a in value['attempts']]); fixtures.write(p, value)
        output = batch/('export-'+label)
        args = [sys.executable, '-X', 'utf8', '-B', str(KIT/'d8_offline.py'), '--baseline', str(ROOT/'runtime/d8/baselines/d8-offline-0.1.0rc1.json'), '--workspace',str(ROOT),'--case',str(case),'--output',str(output)]
        completed = subprocess.run(args, capture_output=True, check=False)
        (batch/('export-'+label+'.log')).write_bytes(completed.stdout+completed.stderr)
        if completed.returncode: raise RuntimeError('fixture_export_failed_'+label)
        receipt=json.loads(completed.stdout)
        rows.append({'sample_declaration':label,'archive':receipt['zip'],'sha256':receipt['archive_sha256'],'real_sample_executions':0})
finally:
    fixtures.ExportGates.tearDownClass()
(batch/'fixtures.json').write_text(json.dumps({'schema':'d8-offline-export-demonstration/v1','origin':'offline_fixture','real_sample_executions':0,'target_requests':0,'cases':rows},ensure_ascii=False,indent=2)+'\n',encoding='utf-8')
print(json.dumps({'batch':str(batch),'cases':rows,'real_sample_executions':0},ensure_ascii=False))
