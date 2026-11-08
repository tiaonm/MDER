"""Read-only true daemon-root filesystem observation; no guessed path fallback."""
import hashlib
import os
from pathlib import Path
import re
import shutil

from verification.e1_acceptance_v16 import receipts as R
from verification.e1_acceptance_v16 import adapter as A

VERSION = "proc-root-filesystem/1"
INSTALL_SETTINGS_SHA = "eebe65d4eb5a8606dd82d6d9d4019a3a1bd1a5e82a226c4344d50caca2b2987b"
FIELDS = ("count", "pid", "command", "start_stat", "start_ns", "engine_id", "device", "fstat", "df", "mountinfo", "end_engine_id", "end_ns", "end_stat")
SCRIPT = r'''set -eu
printf 'PROCROOT-FS/1\n'
n=0; target=''
for p in /proc/[0-9]*; do
  test -r "$p/comm" || continue
  IFS= read -r name < "$p/comm" || continue
  test "$name" = dockerd || continue
  n=$((n+1)); target="$p"
done
printf '@@count\n%s\n' "$n"
test "$n" = 1 || exit 72
printf '@@pid\n%s\n' "${target#/proc/}"
printf '@@command\n'; tr '\000' ' ' < "$target/cmdline"; printf '\n'
printf '@@start_stat\n'; cat "$target/stat"
printf '@@start_ns\n'; readlink "$target/ns/mnt"
printf '@@engine_id\n'; cat "$target/root/var/lib/docker/engine-id"; printf '\n'
printf '@@device\n'; stat -L -c '%d' "$target/root/var/lib/docker"
printf '@@fstat\n'; stat -f -c '%a %S %T %i' "$target/root/var/lib/docker"
printf '@@df\n'; df -Pk "$target/root/var/lib/docker"
printf '@@mountinfo\n'; cat "$target/mountinfo"
printf '@@end_engine_id\n'; cat "$target/root/var/lib/docker/engine-id"; printf '\n'
printf '@@end_ns\n'; readlink "$target/ns/mnt"
printf '@@end_stat\n'; cat "$target/stat"
'''


def _positive(value, *, zero=False):
    R.require(re.fullmatch(r"0|[1-9][0-9]*", value) is not None,
              "RESOURCE_IDENTITY", "canonical nonnegative integer required")
    n = int(value)
    R.require((n >= 0 if zero else n > 0) and n < 2**64,
              "RESOURCE_IDENTITY", "integer outside range")
    return n


def _stat_identity(value, pid):
    match = re.fullmatch(r"([1-9][0-9]*) \(dockerd\) ([^\r\n]+)", value)
    R.require(match is not None and int(match[1]) == pid,
              "RESOURCE_IDENTITY", "exact daemon stat identity required")
    fields = match[2].split()
    R.require(len(fields) >= 20 and fields[0] in ("R", "S", "D", "I"),
              "RESOURCE_IDENTITY", "live daemon with starttime required")
    return pid, _positive(fields[19])


def _unescape(value):
    return re.sub(r"\\(040|011|012|134)", lambda m: chr(int(m[1], 8)), value)


def parse_probe(raw, engine_id, docker_root):
    R.require(type(raw) is bytes and len(raw) <= 2_097_152 and raw.startswith(b"PROCROOT-FS/1\n"),
              "RESOURCE_IDENTITY", "bounded complete proc-root observation required")
    R.require(docker_root == "/var/lib/docker" and type(engine_id) is str and engine_id,
              "RESOURCE_IDENTITY", "only selected Desktop daemon root supported")
    try:
        text = raw.decode("utf-8")
    except UnicodeError as exc:
        raise R.ContractError("RESOURCE_IDENTITY", "probe UTF-8 invalid") from exc
    pieces = re.split(r"(?m)^@@([a-z_]+)\n", text[len("PROCROOT-FS/1\n"):])
    R.require(pieces[0] == "" and len(pieces) == 1 + 2*len(FIELDS),
              "RESOURCE_IDENTITY", "exact complete fields required")
    keys = pieces[1::2]
    R.require(tuple(keys) == FIELDS and len(keys) == len(set(keys)),
              "RESOURCE_IDENTITY", "field order/identity differs")
    value = {k: v.strip() for k,v in zip(keys, pieces[2::2])}
    R.require(value["count"] == "1" and value["engine_id"] == engine_id == value["end_engine_id"],
              "RESOURCE_IDENTITY", "unique daemon and actual engine-id must agree")
    pid = _positive(value["pid"])
    before = _stat_identity(value["start_stat"], pid)
    R.require(before == _stat_identity(value["end_stat"], pid),
              "RESOURCE_IDENTITY", "daemon PID/starttime changed")
    R.require(re.fullmatch(r"mnt:\[[0-9]+\]", value["start_ns"]) is not None
              and value["start_ns"] == value["end_ns"],
              "RESOURCE_IDENTITY", "mount namespace changed or unobserved")
    R.require(value["command"].startswith("/usr/local/bin/dockerd --config-file /run/config/docker/daemon.json"),
              "RESOURCE_IDENTITY", "selected Desktop dockerd command differs")
    mounts = []
    for line in value["mountinfo"].splitlines():
        halves = line.split(" - ")
        R.require(len(halves) == 2, "RESOURCE_IDENTITY", "mount record delimiter")
        left, right = halves[0].split(), halves[1].split()
        R.require(len(left) >= 6 and len(right) >= 3 and re.fullmatch(r"[0-9]+:[0-9]+", left[2]),
                  "RESOURCE_IDENTITY", "malformed actual mount record")
        point = _unescape(left[4])
        if point == "/" or docker_root == point or docker_root.startswith(point.rstrip("/") + "/"):
            mounts.append({"point": point, "device": left[2], "root": _unescape(left[3]),
                           "filesystem": right[0], "source": _unescape(right[1])})
    R.require(bool(mounts), "RESOURCE_IDENTITY", "daemon root mount not found")
    longest = max(len(m["point"]) for m in mounts)
    selected = [m for m in mounts if len(m["point"]) == longest]
    R.require(len(selected) == 1 and selected[0]["filesystem"] == "ext4",
              "RESOURCE_IDENTITY", "unique Desktop data filesystem required")
    mount = selected[0]
    major, minor = [int(x) for x in mount["device"].split(":")]
    # Linux gnu_dev_makedev encoding, not an assumed 8-bit device number.
    device = ((minor & 0xff) | ((major & 0xfff) << 8)
              | ((minor & ~0xff) << 12) | ((major & ~0xfff) << 32))
    R.require(_positive(value["device"], zero=True) == device,
              "RESOURCE_IDENTITY", "directory and mount devices differ")
    stat = value["fstat"].split()
    R.require(len(stat) == 4 and stat[2] in ("ext2/ext3", "ext4")
              and re.fullmatch(r"[0-9a-fA-F]+", stat[3]),
              "RESOURCE_IDENTITY", "filesystem stat incomplete")
    blocks, blocksize = _positive(stat[0], zero=True), _positive(stat[1])
    R.require(512 <= blocksize <= 1_048_576 and blocksize & (blocksize - 1) == 0
              and blocks*blocksize < 2**64,
              "RESOURCE_IDENTITY", "invalid filesystem block accounting")
    df_lines = value["df"].splitlines()
    R.require(len(df_lines) == 2 and df_lines[1].split()[0] == mount["source"],
              "RESOURCE_IDENTITY", "df and selected actual data device differ")
    df_bytes = A.df_available(value["df"].encode("utf-8"))
    # Free blocks can change between two read calls. The lower observation is
    # conservative; equality is not fabricated by substituting a saved number.
    actual = min(blocks*blocksize, df_bytes)
    return {"observer": VERSION, "engine_id": engine_id, "DockerRootDir": docker_root,
            "daemon_pid": pid, "daemon_start_ticks": before[1], "mount_namespace": value["start_ns"],
            "selected_mount": mount, "filesystem_id": stat[3], "df_available_bytes": df_bytes,
            "stat_available_bytes": blocks*blocksize, "actual_bytes": actual,
            "observed_path": "/proc/" + str(pid) + "/root" + docker_root,
            "basis": "exact live engine-id; stable daemon PID/start/mount-namespace; same real device; conservative available value"}


def host_backing_volume():
    R.require(os.name == "nt", "RESOURCE_IDENTITY", "real Windows host required")
    settings = Path(os.environ["USERPROFILE"])/"AppData/Roaming/Docker/install-settings.json"
    raw = settings.read_bytes()
    R.require(hashlib.sha256(raw).hexdigest() == INSTALL_SETTINGS_SHA,
              "RESOURCE_IDENTITY", "preserved actual installation data-root setting changed")
    value = R.loads(raw)
    R.require(value.get("engineTypeWindows") == "wsl2"
              and type(value.get("wslDefaultDataRoot")) is str,
              "RESOURCE_IDENTITY", "explicit original WSL data root required")
    data_root = Path(value["wslDefaultDataRoot"]).resolve()
    disk = data_root/"disk/docker_data.vhdx"
    R.require(disk.is_file(), "RESOURCE_IDENTITY", "actual managed data disk missing")
    stat = disk.stat()
    return {"settings_path": str(settings), "settings_sha256": INSTALL_SETTINGS_SHA,
            "data_root": str(data_root), "disk_path": str(disk),
            "disk_size_bytes": stat.st_size, "disk_creation_epoch": stat.st_birthtime,
            "actual_host_free_bytes": shutil.disk_usage(disk.parent).free,
            "disk_bytes_not_copied_hashed_or_claimed_static": True}
