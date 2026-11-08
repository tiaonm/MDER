# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Conservative recovery of the same idle, previously registered local services.

No pid-file edits, process termination, WAL resets, or cluster initialization.
The complete cold directory is retained privately before native startup.
"""
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import psutil
from product_console import __version__
from product_console.__main__ import ConsoleLifecycle
from product_console.environment import PROFILE, PORT, EnvironmentError, read_credentials, write_json
from product_console.store import Store, canonical
from product_console.imported_tests import has_retained_responsibility as imported_retained
from product_console.project_tests import has_retained_responsibility as fixed_retained
from verification.d21_lifecycle import activate_same_core
from verification.d11_lifecycle_checks import snapshots
from verification.d12_lifecycle_checks import core_snapshot


def utc():
    return datetime.now(timezone.utc).isoformat()


def save(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('x', encoding='utf-8') as out:
        json.dump(value, out, ensure_ascii=False, indent=2, sort_keys=True)
        out.write('\n')


def ordinary(path):
    meta = path.lstat()
    if path.is_symlink() or getattr(meta, 'st_file_attributes', 0) & 0x400:
        raise ValueError('REPARSE_POINT_NOT_ALLOWED')
    return path


def manifest(folder):
    values = {}
    directories = []
    ordinary(folder)
    for parent, dirs, files in os.walk(folder, followlinks=False):
        for name in dirs:
            path = ordinary(Path(parent) / name)
            directories.append(path.relative_to(folder).as_posix())
        for name in files:
            path = ordinary(Path(parent) / name)
            raw = path.read_bytes()
            values[path.relative_to(folder).as_posix()] = {'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}
    return {'files':dict(sorted(values.items())), 'directories':sorted(directories)}


def secure_private(folder, evidence):
    result = subprocess.run(['whoami.exe','/user','/fo','csv','/nh'],capture_output=True,timeout=10,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode:
        raise ValueError('CURRENT_PRINCIPAL_UNCONFIRMED')
    identifiers = re.findall(rb'(?<![A-Za-z0-9-])S-1-[0-9-]+', result.stdout)
    if len(identifiers) != 1:
        raise ValueError('CURRENT_PRINCIPAL_UNCONFIRMED')
    sid = identifiers[0].decode('ascii')
    result = subprocess.run(['icacls.exe',str(folder),'/inheritance:r','/grant:r',
               '*'+sid+':(OI)(CI)F','*S-1-5-18:(OI)(CI)F'],capture_output=True,timeout=10,
               creationflags=subprocess.CREATE_NO_WINDOW)
    with (evidence/'private-acl.stdout.log').open('xb') as out: out.write(result.stdout)
    with (evidence/'private-acl.stderr.log').open('xb') as out: out.write(result.stderr)
    if result.returncode:
        raise ValueError('PRIVATE_COPY_ACL_NOT_APPLIED')
    literal = str(folder).replace("'", "''")
    script = "$ErrorActionPreference='Stop'; $a=[System.IO.Directory]::GetAccessControl('"+literal+"'); $r=@($a.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]) | ForEach-Object { [pscustomobject]@{sid=$_.IdentityReference.Value;type=$_.AccessControlType.ToString();inherited=$_.IsInherited;rights=$_.FileSystemRights.ToString()} }); [pscustomobject]@{protected=$a.AreAccessRulesProtected;rules=$r} | ConvertTo-Json -Depth 4 -Compress"
    result = subprocess.run(['powershell.exe','-NoProfile','-NonInteractive','-Command',script],
              capture_output=True,timeout=10,creationflags=subprocess.CREATE_NO_WINDOW)
    with (evidence/'private-acl-read.stdout.log').open('xb') as out: out.write(result.stdout)
    with (evidence/'private-acl-read.stderr.log').open('xb') as out: out.write(result.stderr)
    if result.returncode:
        raise ValueError('PRIVATE_COPY_ACL_READBACK_FAILED')
    acl = json.loads(result.stdout.decode('utf-8-sig'))
    save(evidence/'private-acl.json',acl)
    rules = acl['rules']
    if (acl.get('protected') is not True or {r['sid'] for r in rules} != {sid,'S-1-5-18'}
         or any(r['type']!='Allow' or r['inherited'] or r['rights']!='FullControl' for r in rules)):
        raise ValueError('PRIVATE_COPY_ACL_SCOPE_MISMATCH')


def database_snapshot(store):
    extra = {}
    with store.connect() as db:
        db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        for table in ('commands','audit'):
            rows=db.execute('SELECT * FROM '+table+' ORDER BY workspace').fetchall()
            rows=sorted(rows,key=canonical)
            extra[table]={'count':len(rows),'sha256':sha256(canonical(rows).encode('utf-8')).hexdigest()}
    return {'product_tables':snapshots(store),'core_tables':core_snapshot(store),'command_and_audit_tables':extra}


def no_postgres_from(env):
    relevant = []
    for p in psutil.process_iter(['pid', 'name']):
        if (p.info['name'] or '').lower() == 'postgres.exe':
            try:
                if Path(p.exe()).samefile(env.pg / 'postgres.exe'):
                    relevant.append(p.pid)
            except psutil.NoSuchProcess:
                continue
            except (psutil.Error, OSError):
                raise ValueError('POSTGRES_INSTANCE_STATE_UNCONFIRMED') from None
    if relevant:
        raise ValueError('POSTGRES_INSTANCE_STILL_PRESENT')


def preflight(lifecycle):
    env = lifecycle.environment
    env.validate_tools()
    env.marker_valid()
    read_credentials(ROOT)  # Validate bindings; credentials are never logged.
    owner = json.loads(env.owner_record.read_text(encoding='utf-8'))
    http = lifecycle.read_owner()
    lines = (env.data / 'postmaster.pid').read_text(encoding='utf-8').splitlines()
    if (owner.get('active') is not True or owner.get('profile') != PROFILE or owner.get('port') != PORT
            or not Path(owner['data_directory']).samefile(env.data)
            or not Path(owner['executable']).samefile(env.pg / 'postgres.exe')
            or len(lines) < 4 or int(lines[0]) != owner['pid'] or int(lines[3]) != PORT
            or abs(int(lines[2]) - owner['create_time']) > 5):
        raise ValueError('SAVED_DATABASE_IDENTITY_NOT_BOUND')
    if not env.process_absent(owner):
        raise ValueError('OLD_DATABASE_PROCESS_PRESENT')
    saved_data = Path(lines[1])
    if not saved_data.exists():
        alias = json.loads(env.alias_record.read_text(encoding='utf-8'))
        if alias.get('owner') != PROFILE or not Path(alias['workspace']).samefile(ROOT):
            raise ValueError('SAVED_ALIAS_NOT_BOUND')
        relative = saved_data.relative_to(Path(alias['alias']))
        if relative.parts != ('runtime','d9','postgres'):
            raise ValueError('PID_DATA_ALIAS_OUTSIDE_EXPECTED_DIRECTORY')
        saved_data = ROOT / relative
    if not saved_data.samefile(env.data):
        raise ValueError('PID_DATA_DIRECTORY_NOT_BOUND')
    if not http or not http.get('server') or not http.get('launcher'):
        raise ValueError('SAVED_HTTP_IDENTITY_MISSING')
    if any(not lifecycle.absent(http[key]) for key in ('server', 'launcher')):
        raise ValueError('OLD_HTTP_PROCESS_PRESENT')
    no_postgres_from(env)
    env.free_port()
    lifecycle.free_port()
    if imported_retained(ROOT) or fixed_retained(ROOT):
        raise ValueError('QUALITY_RESPONSIBILITY_RETAINED')
    return owner, http


def main():
    batch = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8]
    folder = ROOT / 'runtime/d22/service-recovery' / batch
    folder.mkdir(parents=True, exist_ok=False)
    private = ROOT / 'runtime/d22/private/service-recovery' / batch
    lifecycle = ConsoleLifecycle(ROOT)
    env = lifecycle.environment
    result = {'schema': 'd22-native-service-recovery/v1', 'started_at': utc(), 'passed': False,
              'target_executions': 0, 'original_http_drain': 'unconfirmed',
              'script_sha256': sha256(Path(__file__).read_bytes()).hexdigest()}
    try:
        baseline = json.loads((ROOT / 'runtime/d21/baselines' / ('product-console-' + __version__ + '.json')).read_text(encoding='utf-8'))
        if any(sha256((ROOT / p).read_bytes()).hexdigest() != d for p, d in baseline['files'].items()):
            raise ValueError('FROZEN_SOURCE_MISMATCH')
        old_db, old_http = preflight(lifecycle)
        originals = folder / 'original'
        originals.mkdir()
        original_paths = [env.owner_record, lifecycle.owner_path, env.marker, env.data / 'postmaster.pid', env.data / 'postmaster.opts']
        if env.alias_record.exists(): original_paths.append(env.alias_record)
        original_bytes = {path:path.read_bytes() for path in original_paths}
        for path, raw in original_bytes.items():
            with (originals / path.name).open('xb') as out:
                out.write(raw)
        save(folder / 'preflight.json', {'original_database': old_db, 'original_http': old_http,
             'same_tools_processes_absent': True, 'ports_free': [PORT, 18769],
             'quality_responsibility_retained': False, 'original_http_drain': 'unconfirmed',
             'original_http_exit_journal_present': (env.runtime / 'http-exits' / (old_http['instance_id'] + '.json')).exists()})
        source = manifest(env.data)
        if shutil.disk_usage(ROOT).free < sum(v['bytes'] for v in source['files'].values()) + 128 * 1024 * 1024:
            raise ValueError('COLD_COPY_CAPACITY_INSUFFICIENT')
        private.mkdir(parents=True, exist_ok=False)
        secure_private(private,folder)
        copy = private / 'postgres'
        shutil.copytree(env.data, copy)
        if manifest(copy) != source or manifest(env.data) != source:
            raise ValueError('COLD_COPY_OR_SOURCE_CHANGED')
        save(private / 'manifest.json', source)
        result['cold_copy'] = {'location': private.relative_to(ROOT).as_posix(), 'file_count': len(source['files']),
             'directory_count':len(source['directories']), 'bytes': sum(v['bytes'] for v in source['files'].values()),
             'manifest_sha256': sha256(json.dumps(source,sort_keys=True).encode()).hexdigest()}
        save(folder / 'intent.json', {**result, 'action': 'native_pg_ctl_start_same_cluster', 'database_files_unchanged_before_start': True})
        again_db,again_http = preflight(lifecycle)
        if again_db != old_db or again_http != old_http or any(p.read_bytes()!=raw for p,raw in original_bytes.items()) or manifest(env.data)!=source:
            raise ValueError('RECOVERY_INPUT_CHANGED_BEFORE_START')
        env.ascii_root(create=True)
        logs_before = set((env.runtime/'environment-logs').glob('*.log'))
        native_log = env.runtime / ('postgres-recovery-' + batch + '.log')
        try:
            env.command('pg_ctl.exe', ['start', '-D', env.data, '-l', native_log, '-w', '-t', '30'])
            result['native_start']={'confirmed_by_pg_ctl':True}
        except Exception as exc:
            result['native_start']={'confirmed_by_pg_ctl':False,'error_type':type(exc).__name__,
                                    'timed_out':isinstance(exc,subprocess.TimeoutExpired)}
            raise
        finally:
            result['native_start']['management_logs']=[{'path':p.relative_to(ROOT).as_posix(),'sha256':sha256(p.read_bytes()).hexdigest()}
                for p in sorted(set((env.runtime/'environment-logs').glob('*.log'))-logs_before)]
            result['native_start']['database_log']=native_log.relative_to(ROOT).as_posix()
        identity = env.ownership(check_saved=False)
        if identity['pid'] == old_db['pid'] and abs(identity['create_time'] - old_db['create_time']) < 0.01:
            raise ValueError('NEW_GENERATION_NOT_OBSERVED')
        write_json(env.owner_record, {**identity, 'active': True, 'recorded_at': utc(), 'profile': PROFILE,
                   'recovery_receipt': folder.relative_to(ROOT).as_posix()})
        env.event('native_recovery_confirmed', previous_pid=old_db['pid'], previous_generation=old_db['create_time'],
                  identity=identity, original_clean_shutdown_confirmed=False, evidence=folder.relative_to(ROOT).as_posix())
        result['database'] = env.status()
        store = Store.from_root(ROOT, 'D22恢复后只读核验')
        with store.connect() as db:
            db.execute('SET TRANSACTION READ ONLY')
            locks = db.execute("SELECT count(*) AS count FROM d12_core.locks").fetchone()['count']
        result['native_lock_count'] = locks
        save(folder / 'database-before-http.json', database_snapshot(store))
        if locks or imported_retained(ROOT) or fixed_retained(ROOT):
            raise ValueError('EXECUTION_RESPONSIBILITY_REQUIRES_RECONCILIATION')
        result['activation'] = activate_same_core()
        result['http_start'] = lifecycle.start()
        save(folder / 'database-after-http.json', database_snapshot(store))
        before = json.loads((folder / 'database-before-http.json').read_text(encoding='utf-8'))
        after = json.loads((folder / 'database-after-http.json').read_text(encoding='utf-8'))
        if before != after:
            raise ValueError('STARTUP_CHANGED_PRESERVED_DATABASE_OBJECTS')
        result['recorded_tables_unchanged_during_http_start'] = True
        result['passed'] = True
    except Exception as exc:
        result['error_type'] = type(exc).__name__
        result['error'] = str(exc) if isinstance(exc, (ValueError,EnvironmentError)) else 'RECOVERY_STEP_UNCONFIRMED'
        result['resource_responsibility_retained'] = True
    result['finished_at'] = utc()
    save(folder / 'result.json', result)
    print(json.dumps({'passed':result['passed'], 'result':str(folder / 'result.json'), 'error':result.get('error')},ensure_ascii=False))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
