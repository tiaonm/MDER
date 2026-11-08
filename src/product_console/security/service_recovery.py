# 仅核清冷服务过期所有权标记，不恢复任务、重建数据库或补造正常退出journal。
"""User-invoked cold-service marker recovery, not a service/test launcher.

Only expired HTTP/database ownership markers are reconciled. Original markers
are saved before replacement; a missing normal-exit journal stays missing.
Database pages, WAL, task records, reports and credentials are not rewritten.
"""
import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import socket
import uuid

import psutil

from ..environment import Environment, PROFILE, PORT, write_json
from ..local_projects import ordinary


class RecoveryError(RuntimeError):
    pass


def fail(code):
    raise RecoveryError("D24_RECOVERY_" + code)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


# 先保存待核标记实际字节并限制大小，后续写前还须再核未变。
def original(path, originals, *, decode_json=True):
    ordinary(path)
    raw = path.read_bytes()
    if len(raw) > 256 * 1024:
        fail("MARKER_SIZE")
    originals[path] = raw
    return json.loads(raw.decode("utf-8")) if decode_json else raw


def same_path(left, right):
    try:
        return Path(left).samefile(right)
    except (OSError, TypeError, ValueError):
        return False


# PID与创建时间绑定世代；明确缺席或PID复用可区分，权限／查询错误保持未知。
def generation_absent(record):
    if (type(record) is not dict or type(record.get("pid")) is not int or record["pid"] < 1
            or type(record.get("create_time")) not in (int, float)
            or not math.isfinite(record["create_time"]) or record["create_time"] <= 0):
        fail("PROCESS_IDENTITY_INVALID")
    try:
        return abs(psutil.Process(record["pid"]).create_time() - record["create_time"]) > 0.01
    except psutil.NoSuchProcess:
        return True
    except psutil.Error:
        fail("PROCESS_STATE_UNKNOWN")


# 短暂bind但不listen，核清期间占住原端口以排除并行启动，不新建HTTP服务。
@contextmanager
def reserve_port(port):
    with socket.socket() as probe:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            probe.bind(("127.0.0.1", port))
        except OSError:
            fail("PORT_BUSY_" + str(port))
        # Bind without listen: no service is started, and the port remains
        # reserved across the short marker update to exclude a parallel start.
        yield


def no_remaining_postgres(env):
    for process in psutil.process_iter(["name"]):
        if (process.info["name"] or "").lower() != "postgres.exe":
            continue
        try:
            if Path(process.exe()).samefile(env.pg / "postgres.exe"):
                fail("POSTGRES_PROCESS_STILL_PRESENT")
        except psutil.NoSuchProcess:
            continue
        except (psutil.Error, OSError):
            fail("POSTGRES_PROCESS_STATE_UNKNOWN")


# 只读核服务／数据库／盘符标记及原进程身份；发现仍活动时要求正常停止，不用核清替代关机。
def prepare(root, expected_version):
    env = Environment(root)
    env.marker_valid()  # Reads the bound cluster marker; does not start/connect.
    originals, changes = {}, {}
    http_path = env.runtime / "http-owner.json"
    http = original(http_path, originals) if http_path.exists() else None
    workspace = digest(str(env.root).casefold().encode("utf-8"))
    if http is not None:
        if (http.get("version") != expected_version or http.get("workspace") != workspace
                or http.get("profile") != "d9-local-single-operator" or http.get("port") != 18769
                or not same_path(http.get("root"), env.root) or type(http.get("active")) is not bool):
            fail("HTTP_OWNER_BINDING_USE_CORRECT_VERSION")
        for key in ("server", "launcher"):
            if http.get(key) and not generation_absent(http[key]):
                return env, originals, {}, "live_http_use_normal_stop"
        if http.get("active"):
            if not http.get("server") or not http.get("launcher"):
                fail("HTTP_START_IDENTITY_INCOMPLETE")
            instance = http.get("instance_id")
            if not isinstance(instance, str) or str(uuid.UUID(instance)) != instance:
                fail("HTTP_INSTANCE_INVALID")
            journal = ordinary(env.runtime / "http-exits" / (instance + ".json"))
            if not journal.exists():
                changes[http_path] = http
    db_owner = original(env.owner_record, originals)
    if (db_owner.get("profile") != PROFILE or db_owner.get("port") != PORT
            or not same_path(db_owner.get("data_directory"), env.data)
            or not same_path(db_owner.get("executable"), env.pg / "postgres.exe")):
        fail("DATABASE_OWNER_BINDING")
    if not generation_absent(db_owner):
        if changes:
            fail("DATABASE_LIVE_COLD_RECOVERY_NOT_APPLICABLE")
        return env, originals, {}, "live_database_use_normal_stop"
    pidfile = ordinary(env.data / "postmaster.pid")
    if pidfile.exists():
        original(pidfile, originals, decode_json=False)
        lines = originals[pidfile].decode("utf-8").splitlines()
        if (len(lines) < 4 or int(lines[0]) != db_owner["pid"] or int(lines[3]) != PORT
                or abs(int(lines[2]) - db_owner["create_time"]) > 5):
            fail("DATABASE_PID_BINDING")
        saved_data = Path(lines[1])
        if not same_path(saved_data, env.data):
            alias = original(env.alias_record, originals)
            if (alias.get("owner") != PROFILE or not same_path(alias.get("workspace"), env.root)
                    or Path(alias.get("alias", "")).drive not in [letter + ":" for letter in "QRSTUVWXYZ"]
                    or saved_data != Path(alias["alias"]) / "runtime/d9/postgres"):
                fail("DATABASE_PID_DIRECTORY_BINDING")
        changes[pidfile] = None  # Preserve elsewhere, remove only this stale lock.
        changes[env.owner_record] = db_owner
    elif db_owner.get("active") is True:
        # Also completes an interrupted recovery after its PID lock was moved.
        changes[env.owner_record] = db_owner
    # Missing drive mappings after a reboot are expired state, not a reason to
    # delete or recreate the database. Existing mappings remain managed normally.
    if env.alias_record.exists():
        alias = original(env.alias_record, originals)
        drive = Path(alias.get("alias", ""))
        if alias.get("active") and not drive.exists():
            if (alias.get("owner") != PROFILE or not same_path(alias.get("workspace"), env.root)
                    or drive.drive not in [letter + ":" for letter in "QRSTUVWXYZ"]):
                fail("ALIAS_BINDING")
            import ctypes
            if os.name != "nt" or ctypes.windll.kernel32.GetLogicalDrives() & (1 << (ord(drive.drive[0]) - ord("A"))):
                fail("ALIAS_DRIVE_STATE_UNKNOWN")
            changes[env.alias_record] = alias
    if changes:
        no_remaining_postgres(env)
        from ..imported_tests import has_retained_responsibility as imported_retained
        from ..project_tests import has_retained_responsibility as fixed_retained
        if imported_retained(env.root) or fixed_retained(env.root):
            fail("EXISTING_TASK_RESPONSIBILITY_REQUIRES_REVIEW")
    return env, originals, changes, "expired_markers" if changes else "no_recovery_needed"


# 先排除任务保留责任，显式execute后占端口并二次核输入字节；所有原标记先独立备份。
# 只移动已核旧PID锁并追加异常退出核清，数据库页／WAL不动，normal_exit_verified保持False。
def recover(root, expected_version, execute=False):
    from .task_records import has_retained_responsibility
    if has_retained_responsibility(root):
        fail("SECURITY_TASK_RESPONSIBILITY_REMAINS")
    env, originals, changes, reason = prepare(root, expected_version)
    if not changes or not execute:
        return {"ok": True, "recovered": False, "recovery_needed": bool(changes), "reason": reason}
    with ExitStack() as stack:
        for port in (18769, PORT):
            stack.enter_context(reserve_port(port))
        again_env, again_originals, again_changes, _ = prepare(root, expected_version)
        if again_originals != originals or again_changes != changes:
            fail("STATE_CHANGED_RETRY")
        recovery_id = uuid.uuid4().hex
        folder = ordinary(env.runtime / "service-recoveries" / recovery_id)
        folder.mkdir(parents=True, exist_ok=False)
        manifest = {}
        for path, raw in originals.items():
            destination = folder / path.name
            with destination.open("xb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            manifest[path.relative_to(env.root).as_posix()] = {"backup": destination.name,
                                                            "bytes": len(raw), "sha256": digest(raw)}
        record = {"schema": "d24-expired-service-markers/v1", "recovery_id": recovery_id,
                  "recorded_at": datetime.now(timezone.utc).isoformat(), "reason": reason,
                  "originals": manifest, "original_process_generations_absent": True,
                  "ports_reserved": [18769, PORT], "normal_exit_verified": False,
                  "database_integrity_verified": False, "database_pages_or_wal_changed": False,
                  "task_records_changed": False, "services_started": False, "tests_run": False,
                  "changed_markers": [p.relative_to(env.root).as_posix() for p in changes],
                  "committed": False}
        write_json(folder / "intent.json", record)
        for path, raw in originals.items():
            if ordinary(path).read_bytes() != raw:
                fail("MARKER_CHANGED_BEFORE_COMMIT")
        # Only the PID lock is moved. Both absolute paths are checked against
        # the intended workspace; database directories/pages are never moved.
        pidfile = env.data / "postmaster.pid"
        if pidfile in changes:
            target = ordinary(folder / "postmaster.pid.stale")
            if not pidfile.is_relative_to(env.root) or not target.is_relative_to(env.root):
                fail("RECOVERY_PATH")
            pidfile.rename(target)
        for path, value in changes.items():
            if value is None:
                continue
            write_json(path, {**value, "active": False, "phase": "recovered_abnormal_exit",
                              "normal_exit_verified": False, "recovery_id": recovery_id,
                              "recovery_record": (folder / "result.json").relative_to(env.root).as_posix()})
        record["committed"] = True
        write_json(folder / "result.json", record)
        return {"ok": True, "recovered": True, "normal_exit_verified": False,
                "receipt": (folder / "result.json").relative_to(env.root).as_posix(),
                "message": "Expired service markers reconciled; no service or test was started."}


# 默认只观察是否需核清；失败保留标记和核清目录，不猜成功或自动起服务。
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    from workspace_layout import workspace_root
    parser.add_argument("--root", type=Path, default=workspace_root(__file__))
    parser.add_argument("--expected-version", default="0.14.0rc1")
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    try:
        result = recover(args.root, args.expected_version, args.execute)
    except Exception as exc:
        result = {"ok": False, "recovered": False,
                  "error": str(exc) if isinstance(exc, RecoveryError) else "D24_RECOVERY_" + type(exc).__name__.upper(),
                  "message": "Recovery not confirmed; keep existing records and any recovery folder."}
    print(json.dumps(result, ensure_ascii=True))
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
