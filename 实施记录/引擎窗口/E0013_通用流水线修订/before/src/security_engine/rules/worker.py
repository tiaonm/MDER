# 隔离worker先核组合制品清单再导入分析实现，输入路径和源码字节由固定工作目录取得。
"""Isolated native worker. Composition verified before any project module import."""
import hashlib
import json
import os
from pathlib import Path
import sys


# 逐份核组合摘要、任务身份与项目inventory，再分析声明文件；只输出规范结果，控制停止独立退出码。
def main():
    base = Path('/opt/project')
    manifest_raw = (base / 'composition-manifest.json').read_bytes()
    expected = os.environ['NATIVE_COMPOSITION_SHA256']
    if hashlib.sha256(manifest_raw).hexdigest() != expected: raise ValueError('COMPOSITION_MANIFEST_CHANGED')
    manifest = json.loads(manifest_raw)
    for row in manifest['files']:
        name = row['path']
        if name.startswith('/') or '\\' in name or ':' in name or any(x in ('', '.', '..') for x in name.split('/')):
            raise ValueError('COMPOSITION_PATH')
        raw = (base / name).read_bytes()
        if len(raw) != row['bytes'] or hashlib.sha256(raw).hexdigest() != row['sha256']: raise ValueError('COMPOSITION_MEMBER_CHANGED')
    sys.path[:] = [str(base), '/opt/vendor', *[p for p in sys.path if p.startswith('/usr/local/lib')]]
    from security_engine.rules.runner import analyze
    from engine_protocol.rules import canonical, RuleResult
    job = json.loads(Path('/job/job.json').read_bytes())
    if job['composition_sha256'] != expected: raise ValueError('JOB_COMPOSITION_CHANGED')
    # Host availability is a preflight, not the container's 1GiB cgroup allowance.
    memory = dict(line.split(':', 1) for line in Path('/proc/meminfo').read_text().splitlines())
    if int(memory['MemAvailable'].split()[0]) * 1024 < 2 * 1024**3: raise ValueError('LINUX_MEMORY_BELOW_2GIB')
    raw_files = {}
    for row in job['files']:
        name = row['path']
        if name.startswith('/') or '\\' in name or ':' in name or any(x in ('', '.', '..') for x in name.split('/')): raise ValueError('SOURCE_PATH')
        path = Path('/job/source') / name
        if path.stat().st_size > 2097152: raise ValueError('SOURCE_LIMIT')
        raw_files[name] = path.read_bytes()
    rules = json.loads((base / 'rules/native-source/0.2.0-rc1/rules.json').read_bytes())
    models = json.loads((base / 'rules/native-source/0.2.0-rc1/models.json').read_bytes())
    inventory=json.loads(Path('/job/inventory.json').read_bytes())
    from engine_protocol.rules import require,closed,digest
    closed(inventory,('schema','workspace','snapshot_id','project_id','source_sha256','files'))
    require(inventory['schema']=='se.project_inventory/1'and all(inventory[k]==job[k]for k in ('workspace','snapshot_id','project_id')),'PROJECT_INVENTORY_SCOPE')
    require(digest(inventory['files'])==inventory['source_sha256'],'PROJECT_INVENTORY_SHA')
    result = analyze(job, raw_files, rules, models, cancelled=lambda: Path('/control/cancel').exists(),project_inventory=inventory['files'])
    from engine_protocol.project import BUNDLE,unbundle
    if result.get('schema')==BUNDLE:
        rule,_=unbundle(result);payload=canonical(result)
    else:rule=result;payload=RuleResult.parse(result).encoded_bytes
    sys.stdout.buffer.write(payload + b'\n')
    sys.stdout.buffer.flush()
    return 3 if rule['control_stop'] else 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except Exception:
        import traceback
        traceback.print_exc()
        raise SystemExit(2)
