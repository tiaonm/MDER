# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Normally restart only the prepared D9 cluster after a proven stale PID.

No PID file is deleted by this helper. PostgreSQL's own start/recovery path
handles its lock after process absence and the exact local profile are checked.
"""
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import uuid

import psutil

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console.environment import Environment, PROFILE, PORT, write_json


def main():
    env = Environment(ROOT)
    env.validate_tools()
    owner_raw = env.owner_record.read_bytes()
    owner = json.loads(owner_raw)
    profile = json.loads(env.marker.read_bytes())
    raw = (env.data / 'postmaster.pid').read_bytes()
    lines = raw.decode('utf-8').splitlines()
    pid = int(lines[0])
    if (owner.get('profile') != PROFILE or profile.get('profile') != PROFILE
            or owner.get('port') != PORT or int(lines[3]) != PORT or pid != owner['pid']
            or not Path(owner['data_directory']).samefile(env.data)
            or not Path(profile['data_directory']).samefile(env.data)
            or psutil.pid_exists(pid) or not env.process_absent(owner)):
        raise ValueError('EXACT_PREPARED_CLUSTER_AND_ORIGINAL_PROCESS_ABSENCE_REQUIRED')
    env.free_port()
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]
    folder = ROOT / 'runtime/d13/database-recovery' / stamp
    folder.mkdir(parents=True)
    (folder / 'original-owner.json').write_bytes(owner_raw)
    (folder / 'original-postmaster.pid.raw').write_bytes(raw)
    write_json(folder / 'intent.json', {'profile': PROFILE, 'original_pid': pid,
               'original_process_absent': True, 'port_free': True, 'data_directory': str(env.data),
               'operation': 'normal_pg_ctl_start', 'delete_pidfile': False, 'reinitialize': False})
    env.ascii_root(create=True)
    env.command('pg_ctl.exe', ['start', '-D', env.data, '-l', env.runtime / 'postgres.log', '-w', '-t', '30'])
    identity = env.ownership(check_saved=False)
    write_json(env.owner_record, {**identity, 'active': True, 'recorded_at': datetime.now(timezone.utc).isoformat(), 'profile': PROFILE})
    value = {'passed': True, 'status': env.status(), 'original_pid': pid,
             'normal_database_recovery': True, 'data_reinitialized': False,
             'manual_pidfile_deletion': False, 'force_used': False,
             'scope': 'Only the prepared local D9 PostgreSQL cluster; no execution recovery or unknown-lock release.'}
    write_json(folder / 'result.json', value)
    print(json.dumps({'result': str(folder / 'result.json'), **value}, ensure_ascii=False))


if __name__ == '__main__':
    main()
