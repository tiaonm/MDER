# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Prepare the explicitly approved isolated Windows D2 PostgreSQL/Python environment.

No system service is installed. Secrets stay outside the platform release and
are never printed. Downloads use the upstream PostgreSQL/EDB and PyPI paths.
"""
from __future__ import annotations

import argparse
import ctypes
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import urllib.request
import venv
import zipfile

ROOT = Path(__file__).resolve().parents[2]
RUNTIME = ROOT / "runtime/d2"
PG = ROOT / "tools/postgres16/pgsql"
DATA = RUNTIME / "postgres"
PYTHON = ROOT / "env/d2/Scripts/python.exe"
SECRET = RUNTIME / "control-secrets/db.json"
MANIFEST = RUNTIME / "environment.json"
ZIP_URL = "https://get.enterprisedb.com/postgresql/postgresql-16.15-5-windows-x64-binaries.zip"
DOWNLOAD = ROOT / "tools/downloads/postgresql-16.15-5-windows-x64-binaries.zip"
ALIAS_RECORD = RUNTIME / "windows-path-alias.json"


def windows_ascii_alias():
    """A per-user DOS path aliases the same project files; no data is moved."""
    if ALIAS_RECORD.exists():
        recorded = json.loads(ALIAS_RECORD.read_text(encoding="utf-8"))
        alias = Path(recorded["alias"])
        if alias.exists():
            if not alias.samefile(ROOT):
                raise RuntimeError("D2_ASCII_ALIAS_NO_LONGER_MATCHES_WORKSPACE")
            return alias
        letter = alias.drive
        if letter not in [name + ":" for name in "QRSTUVWXYZ"]:
            raise RuntimeError("D2_ASCII_ALIAS_LETTER_INVALID")
        if ctypes.windll.kernel32.GetLogicalDrives() & (1 << (ord(letter[0]) - ord("A"))):
            raise RuntimeError("D2_ASCII_ALIAS_IN_USE")
        result = subprocess.run(["subst.exe", letter, str(ROOT)],
            capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        if result.returncode or not alias.samefile(ROOT):
            raise RuntimeError("D2_ASCII_ALIAS_RESTORE_FAILED")
        recorded.update(active=True, restored_at=now())
        write(ALIAS_RECORD, recorded)
        return alias
    for letter in "QRSTUVWXYZ":
        alias = Path(letter + ":/")
        # GetLogicalDrives includes devices that an exists() call cannot open.
        if ctypes.windll.kernel32.GetLogicalDrives() & (1 << (ord(letter) - ord("A"))):
            continue
        result = subprocess.run(["subst.exe", letter + ":", str(ROOT)],
            capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        if result.returncode == 0 and alias.samefile(ROOT):
            write(ALIAS_RECORD, {"alias":str(alias),"workspace":str(ROOT),"created_at":now(),"active":True,
                "reason":"PostgreSQL Windows UTF8 initdb binary-path compatibility; same files, no move"})
            return alias
    raise RuntimeError("D2_ASCII_PATH_ALIAS_UNAVAILABLE")


def alias_argument(value, alias):
    if isinstance(value, Path):
        try:
            return str(alias / value.relative_to(ROOT))
        except ValueError:
            pass
    return str(value)


def now():
    return datetime.now(timezone.utc).isoformat()


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def command(args, *, env=None):
    alias = Path(json.loads(ALIAS_RECORD.read_text(encoding="utf-8"))["alias"]) if ALIAS_RECORD.exists() else ROOT
    if not alias.samefile(ROOT):
        raise RuntimeError("D2_ASCII_ALIAS_NO_LONGER_MATCHES_WORKSPACE")
    argv = [alias_argument(arg, alias) for arg in args]
    if Path(str(args[0])).name == "pg_ctl.exe":
        # postgres.exe may inherit a captured Windows pipe beyond pg_ctl exit.
        # A real file avoids waiting for the running database to close that pipe.
        log = RUNTIME / "pg_ctl-command.log"
        with log.open("wb") as stream:
            result = subprocess.run(argv, cwd=alias, env=env, stdin=subprocess.DEVNULL,
                stdout=stream, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
        result.stdout, result.stderr = log.read_text(encoding="utf-8", errors="replace"), ""
    else:
        result = subprocess.run(argv, cwd=alias, env=env, stdin=subprocess.DEVNULL,
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            creationflags=subprocess.CREATE_NO_WINDOW)
    if result.returncode:
        if Path(str(args[0])).name in {"initdb.exe", "pg_ctl.exe"}:
            (RUNTIME / (Path(str(args[0])).stem + ".failed.log")).write_text(
                result.stdout + result.stderr, encoding="utf-8")
        # SQL/connection strings may contain credentials: retain no raw command
        # or output on errors. Local setup logs below contain only pg_ctl/initdb.
        raise RuntimeError("D2_ENV_COMMAND_FAILED:" + Path(str(args[0])).name)
    return result.stdout.strip()


def free_port():
    with socket.socket() as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        probe.bind(("127.0.0.1", 15432))


def python_environment():
    if sys.version_info[:3] != (3, 12, 3) or sys.platform != "win32":
        raise RuntimeError("APPROVED_WINDOWS_PYTHON_REQUIRED")
    if not PYTHON.exists():
        venv.EnvBuilder(with_pip=True).create(ROOT / "env/d2")
    report = RUNTIME / "pip-install-report.json"
    # Resolver output is locked and recorded before any D2 Run. Never modify
    # the user's existing Python packages or the frozen D1 dependency lock.
    if not report.exists():
        command([PYTHON, "-m", "pip", "install", "--disable-pip-version-check",
            "--only-binary=:all:", "--index-url", "https://pypi.org/simple",
            "--report", report,
            "fastapi==0.122.0", "psycopg[binary]>=3.2,<3.4", "cryptography>=46,<49",
            "PyYAML==6.0.3", "psutil==5.9.8"])
    frozen = command([PYTHON, "-m", "pip", "freeze", "--all"])
    (RUNTIME / "requirements.environment.lock").write_text(frozen + "\n", encoding="utf-8")


def postgres_binary():
    DOWNLOAD.parent.mkdir(parents=True, exist_ok=True)
    if not DOWNLOAD.exists():
        temporary = DOWNLOAD.with_suffix(".part")
        with urllib.request.urlopen(ZIP_URL, timeout=60) as response, temporary.open("wb") as stream:
            if response.status != 200 or response.headers.get_content_type() != "application/zip":
                raise RuntimeError("EDB_DOWNLOAD_INVALID")
            shutil.copyfileobj(response, stream, 1024 * 1024)
        temporary.replace(DOWNLOAD)
    if not (PG / "bin/postgres.exe").exists():
        destination = PG.parent.resolve()
        destination.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(DOWNLOAD) as archive:
            for info in archive.infolist():
                name = info.filename.replace("\\", "/")
                # Only server/client runtime; no GUI, StackBuilder or installer.
                if not (name.startswith("pgsql/bin/") or name.startswith("pgsql/lib/")
                        or name.startswith("pgsql/share/")):
                    continue
                target = (destination / name).resolve()
                if not target.is_relative_to(destination):
                    raise RuntimeError("ARCHIVE_PATH_INVALID")
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                else:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with archive.open(info) as source, target.open("wb") as sink:
                        shutil.copyfileobj(source, sink)


def prepare_cluster():
    free_port()
    if SECRET.exists() or DATA.exists():
        raise RuntimeError("D2_CLUSTER_ALREADY_PREPARED_USE_START")
    admin_password, control_password = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    RUNTIME.mkdir(parents=True, exist_ok=True)
    SECRET.parent.mkdir(parents=True, exist_ok=True)
    windows_ascii_alias()
    pwfile = SECRET.parent / ".initdb-password"
    try:
        pwfile.write_text(admin_password + "\n", encoding="utf-8")
        output = command([PG / "bin/initdb.exe", "-D", DATA, "-U", "d2_admin",
            "--pwfile", pwfile, "--encoding=UTF8", "--locale=C",
            "--auth-local=scram-sha-256", "--auth-host=scram-sha-256"])
        (RUNTIME / "initdb.log").write_text(output + "\n", encoding="utf-8")
    finally:
        pwfile.unlink(missing_ok=True)
    with (DATA / "postgresql.conf").open("a", encoding="utf-8") as stream:
        stream.write("\n# d2-local-windows-v1: no system service\nlisten_addresses='127.0.0.1'\nport=15432\npassword_encryption='scram-sha-256'\nmax_connections=24\nshared_buffers='64MB'\n")
    (DATA / "pg_hba.conf").write_text("host all all 127.0.0.1/32 scram-sha-256\n", encoding="utf-8")
    write(SECRET, {"admin": {"host":"127.0.0.1","port":15432,"dbname":"quality_d2","user":"d2_admin","password":admin_password},
        "control":{"host":"127.0.0.1","port":15432,"dbname":"quality_d2","user":"d2_control","password":control_password},
        "schema":"d2","profile":"d2-local-windows-v1"})
    start()
    configure_database()


def configure_database():
    script = '''import json,pathlib,psycopg
from psycopg import sql
root=pathlib.Path.cwd()
c=json.loads((root/'runtime/d2/control-secrets/db.json').read_text(encoding='utf-8'))
admin={**c['admin'],'dbname':'postgres'}
with psycopg.connect(**admin,autocommit=True) as db:
 if not db.execute("SELECT 1 FROM pg_roles WHERE rolname='d2_control'").fetchone():
  db.execute(sql.SQL('CREATE ROLE d2_control LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD {}').format(sql.Literal(c['control']['password'])))
 if not db.execute("SELECT 1 FROM pg_database WHERE datname='quality_d2'").fetchone():
  db.execute("CREATE DATABASE quality_d2 OWNER d2_admin ENCODING 'UTF8' TEMPLATE template0")
with psycopg.connect(**c['admin'],autocommit=True) as db:
 db.execute('REVOKE ALL ON DATABASE quality_d2 FROM PUBLIC')
 db.execute('GRANT CONNECT ON DATABASE quality_d2 TO d2_control')
 db.execute("ALTER DATABASE quality_d2 SET timezone='UTC'")
 db.execute('REVOKE CREATE ON SCHEMA public FROM PUBLIC')
 db.execute('CREATE SCHEMA IF NOT EXISTS d2 AUTHORIZATION d2_admin')
 db.execute('GRANT USAGE ON SCHEMA d2 TO d2_control')
 db.execute('ALTER DEFAULT PRIVILEGES FOR ROLE d2_admin IN SCHEMA d2 GRANT SELECT,INSERT,UPDATE,DELETE ON TABLES TO d2_control')
 db.execute('ALTER DEFAULT PRIVILEGES FOR ROLE d2_admin IN SCHEMA d2 GRANT USAGE,SELECT ON SEQUENCES TO d2_control')
 db.execute('ALTER ROLE d2_control SET search_path TO d2,public')
with psycopg.connect(**c['control']) as db:
 row=db.execute("SELECT version(),current_user,(SELECT rolsuper FROM pg_roles WHERE rolname=current_user),(SELECT rolcreatedb FROM pg_roles WHERE rolname=current_user),(SELECT rolcreaterole FROM pg_roles WHERE rolname=current_user)").fetchone()
 observation={'server_version':row[0],'runtime_role':row[1],'runtime_superuser':row[2],'runtime_createdb':row[3],'runtime_createrole':row[4]}
 (root/'runtime/d2/database_observation.json').write_text(json.dumps(observation,indent=2)+'\\n',encoding='utf-8')
'''
    command([PYTHON, "-B", "-c", script])


def start():
    free_port()
    windows_ascii_alias()
    output = command([PG / "bin/pg_ctl.exe", "start", "-D", DATA,
        "-l", RUNTIME / "postgres.log", "-w", "-t", "30"])
    (RUNTIME / "pg_ctl-start.log").write_text(output + "\n", encoding="utf-8")


def stop():
    ownership = '''import json,pathlib,psycopg,psutil
root=pathlib.Path.cwd()
c=json.loads((root/'runtime/d2/control-secrets/db.json').read_text(encoding='utf-8'))
with psycopg.connect(**c['admin']) as db:
 directory=db.execute('SHOW data_directory').fetchone()[0]
 if not pathlib.Path(directory).samefile(root/'runtime/d2/postgres'):
  raise RuntimeError('DATABASE_DIRECTORY_OWNERSHIP_MISMATCH')
pid=int((root/'runtime/d2/postgres/postmaster.pid').read_text().splitlines()[0])
p=psutil.Process(pid)
if not pathlib.Path(p.exe()).samefile(root/'tools/postgres16/pgsql/bin/postgres.exe'):
 raise RuntimeError('DATABASE_PROCESS_OWNERSHIP_MISMATCH')
'''
    command([PYTHON, "-B", "-c", ownership])
    output = command([PG / "bin/pg_ctl.exe", "stop", "-D", DATA,
        "-m", "fast", "-w", "-t", "30"])
    (RUNTIME / "pg_ctl-stop.log").write_text(output + "\n", encoding="utf-8")
    free_port()
    if (DATA / "postmaster.pid").exists():
        raise RuntimeError("D2_POSTMASTER_STOP_NOT_CONFIRMED")
    if ALIAS_RECORD.exists():
        record = json.loads(ALIAS_RECORD.read_text(encoding="utf-8"))
        alias = Path(record["alias"])
        if not alias.samefile(ROOT):
            raise RuntimeError("D2_ASCII_ALIAS_REMOVAL_OWNERSHIP_MISMATCH")
        result = subprocess.run(["subst.exe", alias.drive, "/D"],
            capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        if result.returncode:
            raise RuntimeError("D2_ASCII_ALIAS_REMOVAL_FAILED")
        record.update(active=False, removed_at=now())
        write(ALIAS_RECORD, record)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["prepare", "configure", "start", "stop"])
    args = parser.parse_args()
    if args.action == "start":
        start()
    elif args.action == "stop":
        stop()
    elif args.action == "prepare":
        RUNTIME.mkdir(parents=True, exist_ok=True)
        python_environment()
        postgres_binary()
        prepare_cluster()
    elif args.action == "configure":
        configure_database()
    if args.action in {"prepare", "configure"}:
        pip_report = json.loads((RUNTIME / "pip-install-report.json").read_text(encoding="utf-8"))
        write(MANIFEST, {"profile":"d2-local-windows-v1","prepared_at":now(),
            "python_version":sys.version.split()[0],"python_executable":str(PYTHON),
            "postgres_version":command([PG / "bin/postgres.exe", "--version"]),
            "postgres_official_reference":"https://www.postgresql.org/download/windows/",
            "postgres_vendor_reference":"https://www.enterprisedb.com/download-postgresql-binaries",
            "postgres_vendor_redirect":"https://sbp.enterprisedb.com/getfile.jsp?fileid=1260623",
            "postgres_download_url":ZIP_URL,"postgres_zip_size":DOWNLOAD.stat().st_size,
            "postgres_zip_sha256":sha(DOWNLOAD),"postgres_binary_sha256":sha(PG/'bin/postgres.exe'),
            "windows_path_alias":json.loads(ALIAS_RECORD.read_text(encoding="utf-8")),
            "requirements_lock_sha256":sha(RUNTIME/'requirements.environment.lock'),
            "packages":[{"name":i['metadata']['name'],"version":i['metadata']['version'],
                "url":i['download_info']['url'],"hashes":i['download_info']['archive_info']['hashes']}
                for i in pip_report['install']],
            "database_observation":json.loads((RUNTIME/'database_observation.json').read_text(encoding='utf-8')),
            "system_service_installed":False,"old_cluster_reused":False})
    print(json.dumps({"action":args.action,"ok":True,"manifest":str(MANIFEST)},ensure_ascii=True))


if __name__ == "__main__":
    main()
