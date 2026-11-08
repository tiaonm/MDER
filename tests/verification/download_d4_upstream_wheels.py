"""Fetch only the two fixed D4 upstream-wheel manifests; never install or build.

Default is inert. The guest worker has no Docker or source-execution operation.
"""
from __future__ import annotations

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import time
import urllib.request
from urllib.parse import urlsplit


ROOT = "/srv/quality-platform-d4-6a76cca0b89a"
BATCH = "20261022T174852Z-3027cc09"
WHEEL_ROOT = ROOT + "/dependency-wheelhouse/" + BATCH
FIXED = {
    "inventree.upstream-wheel-files.json": ("e78af0380e9b46bb18df4a0b2bb603008f94d2daaaf16e7b7bcd43acbcd49c06", 168),
    "paperless.upstream-wheel-files.json": ("3ac9dd60f53f124778d99837400f54be361a869607b226d8d00cd9347ea5eff0", 130),
    "source-bindings.json": ("4b764d837c1abeae0e1d62d9d4b8be0bee04be03448eefe580e13f4965481dab", None),
}
ZXING = "https://github.com/paperless-ngx/builder/releases/download/zxing-2.3.0/zxing_cpp-2.3.0-cp312-cp312-linux_x86_64.whl"
MAX_FILE = 128 * 1024 * 1024


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def now():
    return datetime.now(timezone.utc).isoformat()


def write_new(path, value):
    with path.open("xb") as stream:
        stream.write((json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf8"))
        stream.flush()
        os.fsync(stream.fileno())


def regular(path, directory=False):
    for part in [*reversed(path.parents), path]:
        info = part.lstat()
        if stat.S_ISLNK(info.st_mode):
            raise ValueError("download path symlink denied")
    if not (path.is_dir() if directory else path.is_file()):
        raise ValueError("download regular path required")
    return path


def read_inputs(base):
    values = {}
    for name, (expected, count) in FIXED.items():
        raw = regular(base / name).read_bytes()
        if sha(raw) != expected:
            raise ValueError("fixed original manifest SHA mismatch: " + name)
        value = json.loads(raw)
        if count is not None:
            project = name.split(".")[0]
            if value.get("project") != project or len(value["files"]) != count:
                raise ValueError("fixed manifest count/project mismatch")
            seen = set()
            for record in value["files"]:
                filename, url, digest = record["filename"], record["url"], record["sha256"]
                if (not re.fullmatch(r"[A-Za-z0-9_.+-]+\.whl", filename) or filename in seen
                        or not re.fullmatch(r"[0-9a-f]{64}", digest)
                        or record.get("bytes") is not None and not 0 < record["bytes"] <= MAX_FILE):
                    raise ValueError("fixed wheel record invalid")
                parsed = urlsplit(url)
                if url == ZXING:
                    if digest != "15c6b1b6975a2a7d3dc679a05f6aed435753e39a105f37bed11098d00e0b5e79":
                        raise ValueError("original direct URL wheel hash mismatch")
                elif (parsed.scheme != "https" or parsed.netloc != "files.pythonhosted.org"
                      or not parsed.path.startswith("/packages/") or parsed.query or parsed.fragment):
                    raise ValueError("unregistered upstream source")
                seen.add(filename)
        values[name] = value
    return values


class FixedRedirects(urllib.request.HTTPRedirectHandler):
    def __init__(self, github):
        super().__init__()
        self.github = github

    def redirect_request(self, request, file, code, message, headers, newurl):
        parsed = urlsplit(newurl)
        allowed = {"files.pythonhosted.org"}
        if self.github:
            allowed |= {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com"}
        if parsed.scheme != "https" or parsed.netloc not in allowed:
            raise ValueError("upstream redirect outside registered release hosts")
        return super().redirect_request(request, file, code, message, headers, newurl)


def fetch(project, index, record, base):
    started, tick = now(), time.monotonic()
    path = base / project / record["filename"]
    partial = path.with_name(path.name + ".partial")
    row = {"project": project, "name": record["name"], "version": record["version"],
           "filename": record["filename"], "url": record["url"], "expected_sha256": record["sha256"],
           "started_at": started, "attempts": 1, "verified": False}
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), FixedRedirects(record["url"] == ZXING))
        request = urllib.request.Request(record["url"], headers={"User-Agent": "D4-fixed-upstream-wheel-acquisition/1"})
        digest, size = hashlib.sha256(), 0
        with opener.open(request, timeout=45) as response, partial.open("xb") as stream:
            if response.status != 200:
                raise ValueError("upstream release did not return 200")
            while True:
                block = response.read(256 * 1024)
                if not block:
                    break
                size += len(block)
                if size > MAX_FILE or time.monotonic() - tick > 180:
                    raise ValueError("bounded upstream file transfer exceeded")
                stream.write(block)
                digest.update(block)
            stream.flush()
            os.fsync(stream.fileno())
        row.update(bytes=size, sha256=digest.hexdigest())
        if row["sha256"] != record["sha256"] or record.get("bytes") is not None and size != record["bytes"]:
            raise ValueError("original wheel SHA/size mismatch")
        if path.exists():
            raise ValueError("download destination already exists; never overwrite")
        partial.rename(path)
        path.chmod(0o444)
        row.update(verified=True, path=str(path))
    except Exception as error:
        row.update(error=type(error).__name__ + ": " + str(error), partial_retained=partial.exists())
    row.update(finished_at=now(), elapsed_seconds=time.monotonic() - tick)
    write_new(base / "downloads" / (project + "-" + str(index).zfill(3) + ".json"), row)
    return row


def guest_execute():
    if sys.platform != "linux" or os.geteuid() != 0:
        raise ValueError("designated guest preparation operator required")
    base = regular(Path(WHEEL_ROOT), directory=True)
    inputs = read_inputs(base)
    if (base / "download-result.json").exists() or (base / "downloads").exists():
        raise ValueError("batch already attempted; no blind repeat")
    needed = sum(record.get("bytes") or MAX_FILE for name, value in inputs.items() if name.endswith("upstream-wheel-files.json") for record in value["files"])
    if shutil.disk_usage(base).free < needed + 512 * 1024 * 1024:
        raise ValueError("insufficient free space for bounded original wheel acquisition")
    (base / "downloads").mkdir(mode=0o700)
    for project in ("inventree", "paperless"):
        (base / project).mkdir(mode=0o700)
    started, tick, results = now(), time.monotonic(), []
    with ThreadPoolExecutor(max_workers=6) as pool:
        jobs = [pool.submit(fetch, project, index, record, base)
                for project in ("inventree", "paperless")
                for index, record in enumerate(inputs[project + ".upstream-wheel-files.json"]["files"])]
        with (base / "progress.ndjson").open("xb") as progress:
            for job in as_completed(jobs):
                row = job.result()
                results.append(row)
                progress.write((json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n").encode("utf8"))
                progress.flush()
                os.fsync(progress.fileno())
    result = {"schema": "d4-fixed-upstream-wheel-download/v1", "started_at": started, "finished_at": now(),
              "elapsed_seconds": time.monotonic() - tick, "manifest_sha256": {key: value[0] for key, value in FIXED.items()},
              "successful": len(results) == 298 and all(row["verified"] for row in results),
              "counts": {p: sum(row["verified"] for row in results if row["project"] == p) for p in ("inventree", "paperless")},
              "bytes": sum(row.get("bytes", 0) for row in results), "source_builds": 0, "project_executions": 0,
              "pip_resolutions": 0, "source_files_modified": False,
              "files": sorted(results, key=lambda r: (r["project"], r["filename"]))}
    write_new(base / "download-result.json", result)
    print(json.dumps({"path": str(base / "download-result.json"), "sha256": sha((base / "download-result.json").read_bytes()),
                      "successful": result["successful"], "counts": result["counts"]}), flush=True)
    return 0 if result["successful"] else 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--guest-execute", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.guest_execute:
        return guest_execute()
    if not args.execute:
        print(json.dumps({"action": "prepare-only", "read_files": False, "written_files": False, "network_requests": 0,
                          "installs": 0, "source_builds": 0, "project_executions": 0}))
        return 0
    source = Path(__file__).resolve()
    inputs = source.parents[1] / "runtime/d4/dependency-recipes" / BATCH
    read_inputs(inputs)
    files = {name: base64.b64encode((inputs / name).read_bytes()).decode("ascii") for name in FIXED}
    files["download.executed.py"] = base64.b64encode(source.read_bytes()).decode("ascii")
    # The pinned transport reads only its pre-existing authorized SSH reference.
    from d4_remote import run_python
    script = """import base64, hashlib, json, os, pathlib, stat, subprocess
root=pathlib.Path(ROOT_VALUE)
for part in [*reversed(root.parents),root]:
    if stat.S_ISLNK(part.lstat().st_mode): raise ValueError('operator root symlink denied')
if not root.is_dir() or root.stat().st_uid!=0 or root.stat().st_mode & 0o022: raise ValueError('unprotected operator root')
parent=root/'dependency-wheelhouse'
if parent.exists():
    if parent.is_symlink() or not parent.is_dir() or parent.stat().st_uid!=0 or parent.stat().st_mode & 0o077: raise ValueError('unprotected wheelhouse parent')
else: parent.mkdir(mode=0o700)
base=parent/BATCH_VALUE
base.mkdir(mode=0o700,exist_ok=False)
for name,encoded in FILES_VALUE.items():
    path=base/name
    with path.open('xb') as stream: stream.write(base64.b64decode(encoded))
    path.chmod(0o400)
with (base/'worker.stdout.log').open('xb') as out,(base/'worker.stderr.log').open('xb') as err:
    process=subprocess.Popen(['/usr/bin/python3','-I','-B',str(base/'download.executed.py'),'--guest-execute'],stdin=subprocess.DEVNULL,stdout=out,stderr=err,start_new_session=True,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','LC_ALL':'C.UTF-8','HOME':str(base)})
raw=(pathlib.Path('/proc')/str(process.pid)/'stat').read_text()
identity={'pid':process.pid,'start_ticks':int(raw.rsplit(')',1)[1].split()[19])}
record={'schema':'d4-wheel-download-launch/v1','identity':identity,'base':str(base),'script_sha256':hashlib.sha256((base/'download.executed.py').read_bytes()).hexdigest(),'source_builds':0,'project_executions':0}
(base/'launch.json').write_text(json.dumps(record,sort_keys=True,indent=2)+'\\n')
print(json.dumps(record))
""".replace("ROOT_VALUE", repr(ROOT)).replace("BATCH_VALUE", repr(BATCH)).replace("FILES_VALUE", repr(files))
    result = run_python(script, label="download-fixed-upstream-wheels", timeout_seconds=30)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["exit_code"] == 0 and not result["timed_out"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
