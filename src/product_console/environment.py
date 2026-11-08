# 本机产品PostgreSQL的专属生命周期；不是系统服务安装器，也不接管其他数据库。
# 归属由marker、持久owner、进程世代、真实数据目录和数据库SHOW结果共同确认；口令只在私有目录。
"""Independent D9 PostgreSQL lifecycle; no service installation or target access.

Use the existing env/d2 Python and PostgreSQL binaries. Database credentials are
written only under runtime/d9/private and are never included in CLI output.
"""
from __future__ import annotations

import argparse
import ctypes
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import time
import uuid

import psutil
import psycopg
from psycopg import sql

PORT = 15439
DATABASE = "product_d9"
ADMIN = "d9_admin"
APP = "d9_console"
SCHEMA = "d9_product"
PROFILE = "d9-local-windows-v1"


# 只承载有限生命周期错误码，避免CLI把含连接秘密的底层异常原文直接回显。
class EnvironmentError(RuntimeError):
    """A safe error code, suitable for CLI output without credentials."""


# 事件和owner时间统一使用有时区的UTC字符串，和单调时钟轮询期限分开。
def now():
    return datetime.now(timezone.utc).isoformat()


# 同目录独占临时文件写完并fsync后再原子替换元数据；finally仅清本次临时名。
# 它用于可更新owner/状态，不等于证据原件的只增写入函数save_new。
def write_json(path: Path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with temporary.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


# 只读既定私有文件，精确核回环地址/端口/数据库/角色及字段集合；不输出密码。
def read_credentials(root: Path | str):
    path = Path(root).resolve() / "runtime/d9/private/database.json"
    value = json.loads(path.read_text(encoding="utf-8"))
    for name, role in (("admin", ADMIN), ("app", APP)):
        cfg = value.get(name, {})
        if (cfg.get("host"), cfg.get("port"), cfg.get("dbname"), cfg.get("user")) != (
                "127.0.0.1", PORT, DATABASE, role):
            raise EnvironmentError("D9_CREDENTIAL_BINDING_MISMATCH")
        if set(cfg) != {"host", "port", "dbname", "user", "password"} or not cfg["password"]:
            raise EnvironmentError("D9_CREDENTIAL_SCHEMA_INVALID")
    return value


# 管理本根runtime/d9下独立cluster、私有配置和ASCII别名，既有数据保留用于后续启动。
class Environment:
    # 根目录必须真实存在且含DEVELOPMENT；这里只绑定路径，不创建映射或启动数据库。
    def __init__(self, root: Path | str):
        self.root = Path(root).resolve(strict=True)
        if not (self.root / "DEVELOPMENT.md").is_file():
            raise EnvironmentError("D9_WORKSPACE_ROOT_INVALID")
        self.runtime = self.root / "runtime/d9"
        self.data = self.runtime / "postgres"
        self.private = self.runtime / "private"
        self.secret = self.private / "database.json"
        self.pg = self.root / "tools/postgres16/pgsql/bin"
        self.alias_record = self.runtime / "windows-path-alias.json"
        self.owner_record = self.runtime / "postgres-owner.json"
        self.marker = self.runtime / "postgres-profile.json"

    # 每个事件用新UUID文件保留事实，避免用最新状态覆盖早期失败。
    def event(self, action, **facts):
        write_json(self.runtime / "environment-events" / (uuid.uuid4().hex + ".json"),
                   {"recorded_at": now(), "action": action, "profile": PROFILE, **facts})

    # stdout/stderr按原字节分别落盘，另存退出码与编码说明；解码展示不覆盖原件。
    def preserve_subprocess(self, kind, result):
        logs = self.runtime / "environment-logs"
        logs.mkdir(parents=True, exist_ok=True)
        base = logs / (kind + "-" + uuid.uuid4().hex)
        base.with_suffix(".stdout.log").write_bytes(result.stdout)
        base.with_suffix(".stderr.log").write_bytes(result.stderr)
        write_json(base.with_suffix(".json"), {"returncode": result.returncode,
                   "recorded_at": now(), "encoding": "utf-8", "original_bytes_preserved": True})
        result.stdout.decode("utf-8", errors="replace")
        result.stderr.decode("utf-8", errors="replace")

    # 要求Windows/Python3.12、本根env/d2及既有PG二进制；不会因缺工具自动安装。
    def validate_tools(self):
        if sys.platform != "win32" or sys.version_info[:2] != (3, 12):
            raise EnvironmentError("D9_WINDOWS_PYTHON_312_REQUIRED")
        for name in ("initdb.exe", "pg_ctl.exe", "postgres.exe"):
            if not (self.pg / name).is_file():
                raise EnvironmentError("D9_EXISTING_POSTGRES_BINARY_REQUIRED")
        expected_python = self.root / "env/d2/Scripts/python.exe"
        if not expected_python.is_file() or not Path(sys.executable).samefile(expected_python):
            raise EnvironmentError("D9_EXISTING_D2_PYTHON_REQUIRED")

    # 仅通过临时回环绑定确认固定PG端口可用，冲突拒绝而不是按端口结束进程。
    def free_port(self):
        with socket.socket() as probe:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            try:
                probe.bind(("127.0.0.1", PORT))
            except OSError as exc:
                raise EnvironmentError("D9_PORT_NOT_FREE") from exc

    # 核cluster profile、真实工作根/数据根与PG_VERSION=16；同名目录不是足够归属证明。
    def marker_valid(self):
        if not self.marker.exists():
            raise EnvironmentError("D9_PROFILE_MARKER_REQUIRED")
        record = json.loads(self.marker.read_text(encoding="utf-8"))
        if (record.get("profile"), record.get("port"), record.get("database")) != (
                PROFILE, PORT, DATABASE):
            raise EnvironmentError("D9_PROFILE_MARKER_MISMATCH")
        if not Path(record["workspace"]).samefile(self.root):
            raise EnvironmentError("D9_PROFILE_WORKSPACE_MISMATCH")
        if not Path(record["data_directory"]).samefile(self.data):
            raise EnvironmentError("D9_PROFILE_DATA_MISMATCH")
        if (self.data / "PG_VERSION").read_text(encoding="ascii").strip() != "16":
            raise EnvironmentError("D9_POSTGRES_VERSION_MISMATCH")

    # 先尝试Windows短路径并核samefile，只有ASCII且确指本根才返回；不主动改文件系统。
    def _short_root(self):
        kernel = ctypes.windll.kernel32
        kernel.GetShortPathNameW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
        kernel.GetShortPathNameW.restype = ctypes.c_uint32
        size = kernel.GetShortPathNameW(str(self.root), None, 0)
        if not size:
            return None
        buffer = ctypes.create_unicode_buffer(size)
        if not kernel.GetShortPathNameW(str(self.root), buffer, size):
            return None
        candidate = Path(buffer.value)
        if str(candidate).isascii() and candidate.samefile(self.root):
            return candidate
        return None

    # 短路径不可用时复用或显式创建本profile持有的SUBST别名，解决PG管理命令的中文路径限制。
    # 创建前核保存记录、实际目标与盘符空闲；create=False的读取不会擅自分配映射。
    def ascii_root(self, *, create=False):
        short = self._short_root()
        if short is not None:
            return short
        if self.alias_record.exists():
            record = json.loads(self.alias_record.read_text(encoding="utf-8"))
            if record.get("owner") != PROFILE or not Path(record["workspace"]).samefile(self.root):
                raise EnvironmentError("D9_ALIAS_RECORD_OWNERSHIP_MISMATCH")
            alias = Path(record["alias"])
            if alias.drive not in [letter + ":" for letter in "QRSTUVWXYZ"]:
                raise EnvironmentError("D9_ALIAS_LETTER_INVALID")
            if alias.exists():
                if not alias.samefile(self.root):
                    raise EnvironmentError("D9_ALIAS_TARGET_MISMATCH")
                return alias
            if not create:
                raise EnvironmentError("D9_ALIAS_MISSING")
            drive = alias.drive
            if ctypes.windll.kernel32.GetLogicalDrives() & (1 << (ord(drive[0]) - ord("A"))):
                raise EnvironmentError("D9_ALIAS_DRIVE_IN_USE")
        else:
            if not create:
                raise EnvironmentError("D9_ASCII_ALIAS_UNAVAILABLE")
            drive = next((letter + ":" for letter in "ZYXWVUTSRQ"
                          if not ctypes.windll.kernel32.GetLogicalDrives() &
                          (1 << (ord(letter) - ord("A")))), None)
            if drive is None:
                raise EnvironmentError("D9_ASCII_ALIAS_UNAVAILABLE")
            alias = Path(drive + "/")
            record = {"owner": PROFILE, "workspace": str(self.root), "alias": str(alias),
                      "created_at": now(), "nonce": uuid.uuid4().hex}
        result = subprocess.run(["subst.exe", drive, str(self.root)], stdin=subprocess.DEVNULL,
                                capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW,
                                timeout=10)
        self.preserve_subprocess("subst-create", result)
        if result.returncode or not alias.samefile(self.root):
            raise EnvironmentError("D9_ASCII_ALIAS_CREATE_FAILED")
        write_json(self.alias_record, {**record, "active": True, "activated_at": now()})
        return alias

    # 只移除owner/真实根/盘符都一致的本次映射；目标缺失或未知时拒绝，不猜测全局盘符。
    def remove_alias(self):
        if not self.alias_record.exists():
            return
        record = json.loads(self.alias_record.read_text(encoding="utf-8"))
        if not record.get("active"):
            return
        if record.get("owner") != PROFILE or not Path(record["workspace"]).samefile(self.root):
            raise EnvironmentError("D9_ALIAS_REMOVE_OWNER_MISMATCH")
        alias = Path(record["alias"])
        if not alias.exists() or not alias.samefile(self.root):
            raise EnvironmentError("D9_ALIAS_REMOVE_TARGET_UNKNOWN")
        if alias.drive not in [letter + ":" for letter in "QRSTUVWXYZ"]:
            raise EnvironmentError("D9_ALIAS_REMOVE_DRIVE_INVALID")
        result = subprocess.run(["subst.exe", alias.drive, "/D"], stdin=subprocess.DEVNULL,
                                capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW,
                                timeout=10)
        self.preserve_subprocess("subst-remove", result)
        if result.returncode or alias.exists():
            raise EnvironmentError("D9_ALIAS_REMOVE_FAILED")
        write_json(self.alias_record, {**record, "active": False, "removed_at": now()})

    # 仅把本根内Path参数映射到已确认ASCII根；管理输出落真实文件，避免postgres继承未关闭PIPE。
    # 超时/非零退出保留日志并报有限错误，不把pg_ctl命令返回当作完整生命周期验证。
    def command(self, name, arguments, *, timeout=45):
        alias = self.ascii_root(create=False)
        executable = self.pg / name
        argv = []
        for value in [executable, *arguments]:
            if isinstance(value, Path):
                try:
                    value = alias / value.relative_to(self.root)
                except ValueError:
                    pass
            argv.append(str(value))
        logs = self.runtime / "environment-logs"
        logs.mkdir(parents=True, exist_ok=True)
        log = logs / (Path(name).stem + "-" + uuid.uuid4().hex + ".log")
        # postgres.exe must not inherit a captured pipe held open after pg_ctl
        # exits. Every management command writes real bytes to an actual file.
        with log.open("xb") as output:
            result = subprocess.run(argv, cwd=alias, stdin=subprocess.DEVNULL, stdout=output,
                                    stderr=subprocess.STDOUT, timeout=timeout,
                                    creationflags=subprocess.CREATE_NO_WINDOW)
        # Decode explicitly even though logs remain the original subprocess bytes.
        log.read_bytes().decode("utf-8", errors="replace")
        if result.returncode:
            raise EnvironmentError("D9_COMMAND_FAILED_" + Path(name).stem.upper())

    # PID不存在或创建时间已换代才算原进程缺席；权限/元数据失败属于未知而非已停止。
    @staticmethod
    def process_absent(record):
        try:
            process = psutil.Process(int(record["pid"]))
            return abs(process.create_time() - float(record["create_time"])) > 0.01
        except psutil.NoSuchProcess:
            return True
        except (psutil.Error, KeyError, ValueError, OSError) as exc:
            raise EnvironmentError("D9_PREVIOUS_PROCESS_STATE_UNKNOWN") from exc

    # 交叉核postmaster.pid、OS进程、postgres.exe和实际SHOW data_directory/port/listen_addresses/current_user。
    # 普通状态/停止还核持久active owner；首次新启动可在保存owner之前仅跳过这一项。
    def ownership(self, *, check_saved=True):
        self.marker_valid()
        credentials = read_credentials(self.root)
        pidfile = self.data / "postmaster.pid"
        if not pidfile.exists():
            raise EnvironmentError("D9_POSTMASTER_PID_MISSING")
        lines = pidfile.read_text(encoding="utf-8").splitlines()
        if len(lines) < 4:
            raise EnvironmentError("D9_POSTMASTER_PID_INVALID")
        pid, started, port = int(lines[0]), int(lines[2]), int(lines[3])
        process = psutil.Process(pid)
        created = process.create_time()
        if port != PORT or abs(created - started) > 5:
            raise EnvironmentError("D9_POSTMASTER_IDENTITY_MISMATCH")
        if not Path(process.exe()).samefile(self.pg / "postgres.exe"):
            raise EnvironmentError("D9_POSTMASTER_EXECUTABLE_MISMATCH")
        if not Path(lines[1]).samefile(self.data):
            raise EnvironmentError("D9_PID_DATA_DIRECTORY_MISMATCH")
        connection = {**credentials["admin"], "dbname": "postgres", "connect_timeout": 3}
        with psycopg.connect(**connection) as db:
            directory = db.execute("SHOW data_directory").fetchone()[0]
            actual_port = int(db.execute("SHOW port").fetchone()[0])
            listening = db.execute("SHOW listen_addresses").fetchone()[0]
            superuser = db.execute("SELECT current_user").fetchone()[0]
        if not Path(directory).samefile(self.data) or actual_port != PORT:
            raise EnvironmentError("D9_LIVE_DATA_DIRECTORY_MISMATCH")
        if listening != "127.0.0.1" or superuser != ADMIN:
            raise EnvironmentError("D9_LIVE_PROFILE_MISMATCH")
        identity = {"pid": pid, "create_time": created, "executable": str(self.pg / "postgres.exe"),
                    "data_directory": str(self.data), "port": PORT}
        if check_saved:
            if not self.owner_record.exists():
                raise EnvironmentError("D9_SAVED_PROCESS_IDENTITY_REQUIRED")
            saved = json.loads(self.owner_record.read_text(encoding="utf-8"))
            if (not saved.get("active") or saved.get("pid") != pid or
                    abs(saved.get("create_time", 0) - created) > 0.01):
                raise EnvironmentError("D9_SAVED_PROCESS_IDENTITY_MISMATCH")
        return identity

    # 区分从未准备、部分准备、已停止和已核运行；无pidfile仍须核原进程缺席与端口可用。
    def status(self):
        if not self.data.exists() and not self.secret.exists():
            return {"ok": True, "state": "not_prepared", "port": PORT}
        if not self.data.exists() or not self.secret.exists():
            raise EnvironmentError("D9_PARTIAL_PREPARATION")
        self.marker_valid()
        read_credentials(self.root)
        if not (self.data / "postmaster.pid").exists():
            if self.owner_record.exists():
                owner = json.loads(self.owner_record.read_text(encoding="utf-8"))
                if owner.get("active") and not self.process_absent(owner):
                    raise EnvironmentError("D9_PIDFILE_MISSING_PROCESS_STILL_PRESENT")
            self.free_port()
            return {"ok": True, "state": "stopped", "port": PORT, "data_preserved": True}
        identity = self.ownership()
        profile = json.loads(self.marker.read_text(encoding="utf-8"))
        return {"ok": True, "state": "running", "port": PORT,
                "pid": identity["pid"], "create_time": identity["create_time"],
                "ownership_verified": True, "configured": bool(profile.get("configured_at"))}

    # 只从已准备且已停状态启动；完成实际归属核验后才耐久记active owner并回读状态。
    def start(self):
        self.validate_tools()
        state = self.status()
        if state["state"] == "running":
            return state
        if state["state"] != "stopped":
            raise EnvironmentError("D9_PREPARE_REQUIRED")
        self.free_port()
        self.ascii_root(create=True)
        self.event("start_requested")
        self.command("pg_ctl.exe", ["start", "-D", self.data, "-l", self.runtime / "postgres.log",
                                   "-w", "-t", "30"])
        identity = self.ownership(check_saved=False)
        write_json(self.owner_record, {**identity, "active": True, "recorded_at": now(),
                                       "profile": PROFILE})
        self.event("start_confirmed", **identity)
        return self.status()

    # 先核原cluster再用pg_ctl fast停止，随后核原进程/pidfile/端口并保存inactive owner。
    # 只移除本profile的别名，数据目录保留；失败不以删除数据或强制接管来收尾。
    def stop(self):
        self.validate_tools()
        state = self.status()
        if state["state"] == "not_prepared":
            return state
        if state["state"] == "stopped":
            self.remove_alias()
            self.event("already_stopped", data_preserved=True)
            return state
        identity = self.ownership()
        self.event("stop_requested", **identity)
        self.command("pg_ctl.exe", ["stop", "-D", self.data, "-m", "fast", "-w", "-t", "30"])
        deadline = time.monotonic() + 3
        while not self.process_absent(identity) and time.monotonic() < deadline:
            time.sleep(0.05)
        if not self.process_absent(identity) or (self.data / "postmaster.pid").exists():
            raise EnvironmentError("D9_POSTMASTER_STOP_NOT_CONFIRMED")
        self.free_port()
        write_json(self.owner_record, {**identity, "active": False, "stopped_at": now(),
                                       "profile": PROFILE})
        self.remove_alias()
        self.event("stop_confirmed", **identity, port_free=True, data_preserved=True)
        return self.status()

    # 显式创建应用角色/独立库，分别初始化各owner表并配置精细权限；不是普通请求中的自动迁移。
    # 最后以应用角色核无超级用户/建库/建角色/复制/建schema权，真实配置后才记configured_at。
    def configure(self):
        self.ownership()
        credentials = read_credentials(self.root)
        admin = {**credentials["admin"], "dbname": "postgres", "connect_timeout": 3}
        with psycopg.connect(**admin, autocommit=True) as db:
            if db.execute("SELECT 1 FROM pg_roles WHERE rolname=%s", (APP,)).fetchone():
                raise EnvironmentError("D9_APPLICATION_ROLE_ALREADY_EXISTS")
            db.execute(sql.SQL("CREATE ROLE {} LOGIN NOINHERIT NOSUPERUSER NOCREATEDB "
                               "NOCREATEROLE NOREPLICATION PASSWORD {}").format(
                                   sql.Identifier(APP), sql.Literal(credentials["app"]["password"])))
            db.execute(sql.SQL("CREATE DATABASE {} OWNER {} ENCODING 'UTF8' TEMPLATE template0").format(
                sql.Identifier(DATABASE), sql.Identifier(ADMIN)))
        with psycopg.connect(**credentials["admin"], autocommit=True) as db:
            db.execute("REVOKE ALL ON DATABASE product_d9 FROM PUBLIC")
            db.execute("GRANT CONNECT ON DATABASE product_d9 TO d9_console")
            db.execute("ALTER DATABASE product_d9 SET timezone='UTC'")
            db.execute("REVOKE ALL ON SCHEMA public FROM PUBLIC")
            db.execute(sql.SQL("CREATE SCHEMA {} AUTHORIZATION d9_admin").format(sql.Identifier(SCHEMA)))
            db.execute(sql.SQL("GRANT USAGE ON SCHEMA {} TO d9_console").format(sql.Identifier(SCHEMA)))
            # initialize owns per-table grants. No blanket DML defaults: history,
            # sources and audit intentionally have no runtime UPDATE/DELETE.
            db.execute(sql.SQL("ALTER ROLE d9_console SET search_path TO {},pg_catalog").format(sql.Identifier(SCHEMA)))
        from .store import initialize
        initialize(credentials["admin"], app_role=APP)
        from .plans import initialize_plans
        initialize_plans(credentials["admin"], app_role=APP)
        from .plan_references import initialize_plan_references
        initialize_plan_references(credentials["admin"], app_role=APP)
        from .execution_core import initialize_execution_core
        initialize_execution_core(credentials["admin"], self.root, app_role=APP)
        with psycopg.connect(**credentials["app"]) as db:
            row = db.execute("SELECT current_user,rolsuper,rolcreatedb,rolcreaterole,rolreplication "
                             "FROM pg_roles WHERE rolname=current_user").fetchone()
            if row != (APP, False, False, False, False):
                raise EnvironmentError("D9_APPLICATION_ROLE_PRIVILEGES_INVALID")
            if db.execute("SELECT has_schema_privilege(current_user,%s,'CREATE')", (SCHEMA,)).fetchone()[0]:
                raise EnvironmentError("D9_APPLICATION_DDL_PRIVILEGE_INVALID")
        profile = json.loads(self.marker.read_text(encoding="utf-8"))
        write_json(self.marker, {**profile, "configured_at": now(), "schema": SCHEMA})
        self.event("database_configured", application_role=APP, application_superuser=False,
                   application_createdb=False, application_createrole=False,
                   application_replication=False, application_schema_create=False)

    # 只允许全新cluster；生成私有口令、临时initdb口令文件，固定仅回环SCRAM与有限资源。
    # 临时口令文件在finally删除；准备后经start/configure确认，部分失败保留原文件待核，不重建冒充成功。
    def prepare(self):
        self.validate_tools()
        self.free_port()
        if self.data.exists() or self.secret.exists() or self.marker.exists():
            raise EnvironmentError("D9_ALREADY_PREPARED_OR_PARTIAL_USE_STATUS")
        self.private.mkdir(parents=True, exist_ok=True)
        self.ascii_root(create=True)
        credentials = {name: {"host": "127.0.0.1", "port": PORT, "dbname": DATABASE,
                              "user": role, "password": secrets.token_urlsafe(36)}
                       for name, role in (("admin", ADMIN), ("app", APP))}
        write_json(self.secret, credentials)
        self.event("prepare_requested", database=DATABASE, data_directory=str(self.data))
        password_file = self.private / ".initdb-password"
        try:
            with password_file.open("x", encoding="utf-8", newline="\n") as stream:
                stream.write(credentials["admin"]["password"] + "\n")
            self.command("initdb.exe", ["-D", self.data, "-U", ADMIN, "--pwfile", password_file,
                                       "--encoding=UTF8", "--locale=C",
                                       "--auth-local=scram-sha-256", "--auth-host=scram-sha-256"])
        finally:
            password_file.unlink(missing_ok=True)
        with (self.data / "postgresql.conf").open("a", encoding="utf-8", newline="\n") as stream:
            stream.write("\n# d9-local-windows-v1, independent cluster, no system service\n"
                         "listen_addresses='127.0.0.1'\nport=15439\n"
                         "password_encryption='scram-sha-256'\nmax_connections=24\n"
                         "shared_buffers='64MB'\n")
        (self.data / "pg_hba.conf").write_text("host all all 127.0.0.1/32 scram-sha-256\n", encoding="utf-8")
        write_json(self.marker, {"profile": PROFILE, "workspace": str(self.root),
                                 "data_directory": str(self.data), "port": PORT,
                                 "database": DATABASE, "prepared_at": now(),
                                 "system_service_installed": False, "old_cluster_reused": False})
        self.start()
        self.configure()
        self.event("prepare_completed", database=DATABASE)
        return self.status()


# 四种动作由用户显式选择；有限错误投影与事件保留未知/未完成，不泄漏连接原文。
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "start", "stop", "status"))
    from workspace_layout import workspace_root
    parser.add_argument("--root", type=Path, default=workspace_root(__file__))
    args = parser.parse_args()
    environment = None
    try:
        environment = Environment(args.root)
        result = getattr(environment, args.action)()
    except Exception as exc:
        error = str(exc) if isinstance(exc, EnvironmentError) else "D9_" + type(exc).__name__.upper()
        if environment is not None and args.action != "status":
            environment.event("action_failed", requested_action=args.action, error=error,
                              state="unknown_or_incomplete", original_files_preserved=True)
        print(json.dumps({"ok": False, "action": args.action, "error": error}, ensure_ascii=True))
        return 1
    print(json.dumps({"action": args.action, **result}, ensure_ascii=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
