"""Read-only, task-specific pre/post SIGINT gates for the original RC2 DB.

No module import performs task I/O. A snapshot is a bounded observation, not
an exclusive database freeze or proof of graceful application shutdown.
Raw rows/tokens/passwords never leave this process or enter the gate records.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import stat
import time

from setup_d4_linux import save


ROOT = Path('/srv/quality-platform-d4-6a76cca0b89a')
RUN = '031c6914-9cf8-48ed-8b1b-de1d427d4156'
OPERATION = '0108da8f-7908-45fb-b21a-4b1845ab1124'
SCOPE = '43d313cd-19e3-4e62-92c2-2bba88bb284a'
ROLES = ('d2_control', 'd4_admin')
TABLES = tuple(sorted(('entities', 'entity_links', 'meta', 'principals', 'target_locks', 'runs',
    'accounts', 'reservations', 'operations', 'actions', 'events', 'commands', 'outbox',
    'receipts', 'observation_index', 'intakes', 'd3_progress', 'd3_cancellations',
    'd4_projects', 'd4_actions', 'd4_unknowns', 'd4_resolutions')))
TEMP_NAME = re.compile(r'(?:^|[.\-])(?:tmp|temp|pending|partial|part)(?:$|[.\-])', re.I)


class QuiescenceError(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def require(value, code):
    if not value:
        raise QuiescenceError(code)


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode('utf-8')


def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            require(key not in result, 'QUIESCENCE_JSON_DUPLICATE_KEY')
            result[key] = value
        return result
    try:
        return json.loads(raw, object_pairs_hook=pairs,
            parse_constant=lambda _: (_ for _ in ()).throw(QuiescenceError('QUIESCENCE_NONFINITE_JSON')))
    except (UnicodeError, json.JSONDecodeError, RecursionError):
        raise QuiescenceError('QUIESCENCE_JSON_INCOMPLETE_OR_INVALID') from None


def checked(path, *, directory=False):
    path = Path(path)
    require(path.is_absolute() and path.is_relative_to(ROOT) and '..' not in path.parts, 'QUIESCENCE_OWNED_PATH_REQUIRED')
    for part in (*reversed(path.parents), path):
        info = part.lstat()
        require(not stat.S_ISLNK(info.st_mode) and not getattr(info, 'st_file_attributes', 0) & 0x400, 'QUIESCENCE_LINK_DENIED')
    info = path.stat()
    require(path.is_dir() if directory else path.is_file() and info.st_nlink == 1, 'QUIESCENCE_ORDINARY_PATH_REQUIRED')
    return path


def multiset_digest(rows):
    """Hash full PostgreSQL JSON text rows, retaining multiplicity, never emit rows."""
    values, total = [], 0
    for row in rows:
        require(type(row) is str, 'QUIESCENCE_POSTGRES_ROW_TEXT_REQUIRED')
        value = row.encode('utf-8'); total += len(value)
        require(len(values) < 100000 and total <= 64 * 1024 * 1024, 'QUIESCENCE_TABLE_SIZE_LIMIT')
        values.append(value)
    digest = hashlib.sha256()
    for value in sorted(values):
        digest.update(len(value).to_bytes(8, 'big')); digest.update(value)
    return {'count': len(values), 'sha256': digest.hexdigest()}


def activity(connection):
    connection.execute('SELECT pg_stat_clear_snapshot()')
    row = connection.execute("""SELECT
        count(*) FILTER (WHERE state='active') AS active,
        count(*) FILTER (WHERE state IN ('idle in transaction','idle in transaction (aborted)')) AS idle_in_transaction,
        count(*) FILTER (WHERE xact_start IS NOT NULL) AS open_transactions
        FROM pg_stat_activity WHERE datname=%s AND usename=ANY(%s) AND pid<>pg_backend_pid()""",
        ('quality_d4_rc2', list(ROLES))).fetchone()
    prepared = connection.execute('SELECT count(*) AS prepared FROM pg_prepared_xacts WHERE database=%s', ('quality_d4_rc2',)).fetchone()
    unexpected = connection.execute("""SELECT count(*) AS active_other_roles FROM pg_stat_activity
        WHERE datname=%s AND NOT (usename=ANY(%s)) AND pid<>pg_backend_pid() AND xact_start IS NOT NULL""",
        ('quality_d4_rc2', list(ROLES))).fetchone()
    facts = {key: row[key] for key in ('active', 'idle_in_transaction', 'open_transactions')} | {
        'prepared': prepared['prepared'], 'active_other_roles': unexpected['active_other_roles']}
    require(all(type(value) is int and value == 0 for value in facts.values()), 'QUIESCENCE_DATABASE_TRANSACTION_ACTIVE')
    return facts


class ManagementQuiescence:
    def __init__(self, root, phase, events, *, connector=None):
        require(Path(root) == ROOT and phase in {'old-managers', 'rc4-supervisor'}, 'QUIESCENCE_FIXED_PROFILE_REQUIRED')
        self.root, self.phase, self.events = Path(root), phase, Path(events)
        self.connector = connector

    def tick(self):
        require(time.monotonic() < self.deadline, 'QUIESCENCE_BOUNDED_OBSERVATION_EXPIRED')

    def credentials(self):
        path = checked(self.root / 'preparation-secrets/rc2/db-admin.json')
        require(path.stat().st_size <= 8192, 'QUIESCENCE_CREDENTIAL_FILE_SIZE')
        value = strict_json(path.read_bytes())
        require(type(value) is dict and set(value) == {'host', 'port', 'dbname', 'user', 'password'}
            and {key: value[key] for key in ('host', 'port', 'dbname', 'user')} == {
                'host': '127.0.0.1', 'port': 15442, 'dbname': 'quality_d4_rc2', 'user': 'd4_admin'}
            and type(value['password']) is str and bool(value['password']), 'QUIESCENCE_EXACT_ADMIN_REFERENCE_REQUIRED')
        return value

    def database(self):
        self.tick()
        credential = self.credentials()
        if self.connector is None:
            import psycopg
            from psycopg.rows import dict_row
            connect = lambda **kwargs: psycopg.connect(row_factory=dict_row, **kwargs)
        else:
            connect = self.connector
        try:
            with connect(**credential, connect_timeout=3) as db:
                db.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY')
                db.execute("SET LOCAL statement_timeout='3000ms'")
                db.execute("SET LOCAL lock_timeout='1000ms'")
                who = db.execute("""SELECT current_database() AS db,current_user AS role,inet_server_port() AS port,
                    current_setting('transaction_read_only') AS read_only""").fetchone()
                require(who == {'db': 'quality_d4_rc2', 'role': 'd4_admin', 'port': 15442, 'read_only': 'on'}, 'QUIESCENCE_DATABASE_IDENTITY_CHANGED')
                roles = db.execute('SELECT rolname FROM pg_roles WHERE rolname=ANY(%s) ORDER BY rolname', (list(ROLES),)).fetchall()
                require({row['rolname'] for row in roles} == set(ROLES), 'QUIESCENCE_ACTUAL_DATABASE_ROLES_REQUIRED')
                first = activity(db)
                names = db.execute("SELECT tablename FROM pg_tables WHERE schemaname='d2' ORDER BY tablename").fetchall()
                require({row['tablename'] for row in names} == set(TABLES) | {'schema_migrations'}, 'QUIESCENCE_EXACT_TABLE_SET_REQUIRED')
                facts = {}
                for name in (*TABLES, 'schema_migrations'):
                    self.tick()
                    # Names are the fixed source-verified whitelist, never caller input.
                    rows = db.execute('SELECT to_jsonb(t)::text AS row_json FROM d2.' + name + ' AS t')
                    facts[name] = multiset_digest(row['row_json'] for row in rows)
                self.tick()
                history = multiset_digest(row['row_json'] for row in db.execute(
                    'SELECT to_jsonb(t)::text AS row_json FROM public.d4_migration_history AS t'))
                last = activity(db)
                self.tick()
                return {'business_tables': {name: facts[name] for name in TABLES},
                        'migration_metadata': facts['schema_migrations'], 'actual_migration_history': history,
                        'business_table_count': 22,
                        'actual_catalog_table_count': 23, 'checked_database': 'quality_d4_rc2',
                        'checked_roles': list(ROLES), 'own_backend_excluded': True, 'before': first, 'after': last}
        finally:
            credential.clear()

    def protected_roots(self):
        paths = [self.root / 'management-recovery/rc3-v1',
            self.root / 'supervisor/rc2/inventree' / OPERATION,
            self.root / 'intake/rc2' / SCOPE / RUN / OPERATION,
            self.root / 'store/rc2/staging', self.root / 'store/rc2/evidence']
        if self.phase == 'rc4-supervisor':
            paths.append(self.root / 'management-recovery/rc4-v1')
        return paths

    def filesystem(self):
        files, total = {}, 0
        for root in self.protected_roots():
            checked(root, directory=True)
            if root == self.root / 'store/rc2/staging':
                require(not any(root.iterdir()), 'QUIESCENCE_UNCOMMITTED_EVIDENCE_STAGING')
            for path in sorted(root.rglob('*')):
                self.tick(); checked(path, directory=path.is_dir())
                require(not TEMP_NAME.search(path.name), 'QUIESCENCE_PARTIAL_OR_PENDING_PATH')
                if path.is_dir():
                    continue
                info = path.stat()
                require(info.st_size <= 2 * 1024 * 1024 and len(files) < 512, 'QUIESCENCE_FILE_LIMIT')
                value = path.read_bytes(); total += len(value)
                require(total <= 64 * 1024 * 1024 and len(value) == info.st_size, 'QUIESCENCE_FILE_CHANGED_DURING_READ')
                if path.suffix.lower() == '.json':
                    strict_json(value)
                files[path.relative_to(self.root).as_posix()] = {'size_bytes': len(value), 'sha256': hashlib.sha256(value).hexdigest()}
        return files

    def observe(self, stage, expected=None):
        require(type(stage) is str and re.fullmatch(r'[a-z][a-z0-9-]{0,99}', stage), 'QUIESCENCE_STAGE_INVALID')
        self.deadline = time.monotonic() + 15
        try:
            first_db = self.database(); first_files = self.filesystem()
            last_db = self.database(); last_files = self.filesystem()
            require(first_db == last_db and first_files == last_files, 'QUIESCENCE_FACT_CHANGED_DURING_OBSERVATION')
            current = {'database': last_db, 'files': last_files}
            require(expected is None or current == expected, 'QUIESCENCE_FACT_CHANGED_SINCE_PREFLIGHT')
            save(self.events / ('quiescence-' + stage + '.json'), {
                'schema': 'd4-management-quiescence/v1', 'stage': stage, 'phase': self.phase,
                'observed_at': datetime.now(timezone.utc).isoformat(), 'passed': True, 'facts': current,
                'credential_reference': str(self.root / 'preparation-secrets/rc2/db-admin.json'),
                'known_retiring_intents_are_not_orphan_temporary_files': True,
                'graceful_application_exit_proven': False,
                'limits': 'Point-in-time read-only checks; no exclusive database freeze, graceful-shutdown claim, row/token output or cleanup mutation.'})
            return current
        except Exception as error:
            code = error.code if isinstance(error, QuiescenceError) else type(error).__name__
            save(self.events / ('quiescence-' + stage + '-failed.json'), {
                'schema': 'd4-management-quiescence/v1', 'stage': stage, 'phase': self.phase, 'passed': False,
                'error': code, 'responsibility_retained': True, 'automatic_partial_file_cleanup': False,
                'graceful_application_exit_proven': False})
            raise
