"""One approved D4 tool-wheel image preparation job, on the designated Kali.

This is an operator script outside the frozen platform. It accepts no project,
sdist, package list, version override, shell command or arbitrary image source.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
from urllib.parse import urlsplit
from urllib.request import Request, urlopen
from uuid import uuid4


SESSION = "6a76cca0b89a"
ROOT = Path("/srv/quality-platform-d4-" + SESSION)
BASE_IMAGE = "sha256:3c4d812a6efe003770aafbdba65f9c1960ba8234ab23a133934205a70bdcda77"
TOOLS = {"pip": "25.0.1", "setuptools": "80.9.0", "wheel": "0.45.1", "setuptools-scm": "8.3.1", "packaging": "24.2"}


def now():
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def canonical(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + "\n").encode("utf-8")


def write(path, raw):
    with Path(path).open("xb") as stream:
        stream.write(raw); stream.flush(); os.fsync(stream.fileno())


def save(path, value):
    write(path, canonical(value))


def process_identity(pid):
    try:
        fields = Path("/proc", str(pid), "stat").read_text(encoding="ascii").rsplit(")", 1)[1].split()
        return {"pid": pid, "starttime": int(fields[19]), "state": fields[0]}
    except FileNotFoundError:
        return None


class Job:
    def __init__(self, directory):
        if sys.platform != "linux" or directory.parent != ROOT / "operator-jobs" or not directory.is_dir():
            raise ValueError("only the designated precreated D4 operator job directory is allowed")
        for path in (*reversed(directory.parents), directory):
            if path.is_symlink():
                raise ValueError("operator path cannot traverse a link")
        if json.loads((ROOT / "owner.json").read_text())["session"] != SESSION:
            raise ValueError("D4 owner differs")
        self.directory, self.sequence, self.handle = directory, 0, None
        self.creation_attempted, self.build_pending = False, False
        self.labels = {"quality-platform.d4.session": SESSION, "quality-platform.d4.tool-builder-job": directory.name}
        self.config = directory / "docker-config"; self.config.mkdir(mode=0o700)
        self.environment = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": str(self.config),
            "DOCKER_HOST": "unix:///var/run/docker.sock", "DOCKER_CONFIG": str(self.config), "DOCKER_BUILDKIT": "0", "LANG": "C.UTF-8"}
        self.cleanup = {"attempts": [], "confirmed": False}

    def docker(self, argv, *, timeout=30, allowed_failure=False):
        self.sequence += 1
        stem = self.directory / (f"docker-{self.sequence:03d}")
        full = ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock", *argv]
        started = now()
        try:
            result = subprocess.run(full, env=self.environment, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            write(stem.with_suffix(".stdout"), exc.stdout or b"")
            write(stem.with_suffix(".stderr"), exc.stderr or b"")
            save(stem.with_suffix(".json"), {"argv": full, "started_at": started, "finished_at": now(), "exit_code": None, "timed_out": True})
            raise RuntimeError("owned Docker command timed out; no automatic redispatch") from None
        write(stem.with_suffix(".stdout"), result.stdout)
        write(stem.with_suffix(".stderr"), result.stderr)
        save(stem.with_suffix(".json"), {"argv": full, "started_at": started, "finished_at": now(), "exit_code": result.returncode, "timed_out": False})
        if result.returncode and not allowed_failure:
            raise RuntimeError("owned Docker command failed; original output retained")
        return result

    def download(self, url, output, *, maximum):
        if urlsplit(url).scheme != "https" or urlsplit(url).hostname not in {"pypi.org", "files.pythonhosted.org"}:
            raise ValueError("official PyPI HTTPS sources only")
        request = Request(url, headers={"User-Agent": "D4-approved-tool-wheel-preparation/1"})
        with urlopen(request, timeout=30) as response:
            if urlsplit(response.url).hostname not in {"pypi.org", "files.pythonhosted.org"}:
                raise ValueError("download left the official source")
            raw = response.read(maximum + 1)
            if len(raw) > maximum:
                raise ValueError("bounded tool input exceeded")
            record = {"url": url, "final_url": response.url, "response_headers": dict(response.headers),
                "size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "received_at": now()}
        write(output, raw)
        save(output.with_name(output.name + ".download.json"), record)
        return raw, record

    def prepare(self):
        base = json.loads(self.docker(["image", "inspect", BASE_IMAGE]).stdout)
        if len(base) != 1 or base[0]["Id"] != BASE_IMAGE:
            raise ValueError("the pre-existing exact official Python image is required")
        save(self.directory / "base-image.json", base[0])
        context = self.directory / "context"; context.mkdir(mode=0o700)
        tools = context / "tools"; tools.mkdir(mode=0o700)
        records = []
        for name, version in TOOLS.items():
            raw, metadata_record = self.download("https://pypi.org/pypi/" + name + "/" + version + "/json",
                self.directory / (name + "-" + version + "-pypi.json"), maximum=2 * 1024 * 1024)
            metadata = json.loads(raw)
            selected = [item for item in metadata["urls"] if item["packagetype"] == "bdist_wheel"
                and item["filename"].endswith(("-py3-none-any.whl", "-py2.py3-none-any.whl")) and not item.get("yanked")]
            if metadata["info"]["version"] != version or len(selected) != 1:
                raise ValueError("one exact approved compatible tool wheel is required")
            item = selected[0]
            if Path(item["filename"]).name != item["filename"] or urlsplit(item["url"]).hostname != "files.pythonhosted.org":
                raise ValueError("invalid official tool file identity")
            wheel, record = self.download(item["url"], tools / item["filename"], maximum=8 * 1024 * 1024)
            if record["sha256"] != item["digests"]["sha256"] or len(wheel) != item["size"]:
                raise ValueError("official tool digest or size differs")
            records.append({"name": name, "version": version, "filename": item["filename"], "path": str(tools / item["filename"]),
                "url": item["url"], "sha256": record["sha256"], "size_bytes": len(wheel), "metadata_sha256": metadata_record["sha256"],
                "source": "upstream PyPI wheel"})
        save(self.directory / "tool-inputs.json", {"base_image_id": BASE_IMAGE, "tools": records, "project_or_sdist_inputs": []})
        # Download response sidecars stay outside the COPY input to keep the
        # image inputs precisely the five official wheel bytes.
        for entry in records:
            sidecar = Path(entry["path"] + ".download.json")
            os.rename(sidecar, self.directory / sidecar.name)
        argv = ["/usr/local/bin/python", "-I", "-B", "-m", "pip", "install", "--disable-pip-version-check", "--no-index",
            "--only-binary=:all:", "--no-deps", "--no-cache-dir", "--no-compile", "--find-links=/opt/d4-builder-tools",
            "--report=/opt/d4-builder-tools/install-report.json", *[name + "==" + version for name, version in TOOLS.items()]]
        save(self.directory / "tool-install-argv.json", {"argv": argv, "network": "none", "project_or_sdist_inputs": []})
        dockerfile = ("FROM " + BASE_IMAGE + "\nCOPY tools/ /opt/d4-builder-tools/\n"
            "ENV PIP_NO_INDEX=1 PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 PYTHONDONTWRITEBYTECODE=1 "
            "SOURCE_DATE_EPOCH=1761091200 PYTHONHASHSEED=0 TZ=UTC LANG=C.UTF-8\nRUN " + json.dumps(argv) + "\n")
        write(context / "Dockerfile", dockerfile.encode("utf-8"))
        build = ["build", "--network", "none", "--pull=false", "--rm", "--force-rm", "--iidfile", str(self.directory / "image-id")]
        for key, value in self.labels.items():
            build.extend(["--label", key + "=" + value])
        build.extend(["--file", str(context / "Dockerfile"), str(context)])
        self.build_pending = True
        self.docker(build, timeout=240)
        self.build_pending = False
        image = (self.directory / "image-id").read_text().strip()
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
            raise ValueError("immutable built image identity missing")
        inspected = json.loads(self.docker(["image", "inspect", image]).stdout)[0]
        if inspected["Id"] != image or any(inspected["Config"]["Labels"].get(key) != value for key, value in self.labels.items()):
            raise ValueError("built image ownership differs")
        save(self.directory / "builder-image.json", inspected)
        installed = self.inventory(image)
        return {"image_id": image, "base_image_id": BASE_IMAGE, "python_version": installed["python_version"],
            "tools": records, "installed": installed["installed"], "tool_install_report": installed["pip_install_report"],
            "project_or_sdist_executed": False}

    def owned(self):
        value = json.loads(self.docker(["inspect", self.handle["id"]]).stdout)[0]
        if (value["Id"] != self.handle["id"] or value["Created"] != self.handle["created"] or value["Image"] != self.handle["image"]
                or value["Name"] != "/" + self.handle["name"] or any(value["Config"]["Labels"].get(key) != item for key, item in self.labels.items())):
            raise RuntimeError("tool inventory resource identity mismatch")
        return value

    def inventory(self, image):
        out = self.directory / "inventory"; out.mkdir(mode=0o777); os.chmod(out, 0o777)
        name = "d4-tool-inventory-" + self.directory.name
        script = ("import importlib.metadata as m,json,pathlib,sys,time; "
            "v={'python_version':sys.version,'installed':{k:m.version(k) for k in " + repr(list(TOOLS)) + "},"
            "'pip_install_report':json.loads(pathlib.Path('/opt/d4-builder-tools/install-report.json').read_text())}; "
            "pathlib.Path('/out/installed.json').write_text(json.dumps(v,sort_keys=True)); time.sleep(60)")
        argv = ["create", "--pull", "never", "--name", name, "--network", "none", "--ipc", "none", "--read-only", "--user", "10001:10001",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "64", "--memory", "256m", "--cpus", "1",
            "--mount", "type=bind,src=" + str(out) + ",dst=/out", "--entrypoint", "/usr/local/bin/python"]
        for key, value in self.labels.items():
            argv.extend(["--label", key + "=" + value])
        argv.extend([image, "-I", "-B", "-c", script])
        save(self.directory / "inventory-create-intended.json", {"name": name, "image": image, "labels": self.labels})
        self.creation_attempted = True
        identifier = self.docker(argv).stdout.decode().strip()
        save(self.directory / "inventory-create-returned.json", {"id": identifier})
        value = json.loads(self.docker(["inspect", identifier]).stdout)[0]
        self.handle = {"id": value["Id"], "created": value["Created"], "image": image, "name": name}
        save(self.directory / "inventory-handle.json", self.handle)
        self.owned()
        self.docker(["start", identifier])
        state = self.owned()["State"]
        self.original = process_identity(state["Pid"]) if state["Running"] and state["Pid"] > 0 else None
        if self.original is None:
            raise RuntimeError("inventory original PID was not captured")
        save(self.directory / "inventory-original-process.json", self.original)
        end = time.monotonic() + 10
        while not (out / "installed.json").exists() and time.monotonic() < end:
            time.sleep(.05)
        installed = json.loads((out / "installed.json").read_text())
        if installed["installed"] != TOOLS or not installed["python_version"].startswith("3.12.15 "):
            raise ValueError("installed tool or interpreter versions differ")
        save(self.directory / "installed-tools.json", installed)
        return installed

    def close(self):
        if self.handle is None:
            self.cleanup = {"attempts": [{"at": now(), "inventory_creation_attempted": self.creation_attempted,
                "build_dispatch_unresolved": self.build_pending}], "confirmed": not self.creation_attempted and not self.build_pending}
            return
        try:
            before = self.owned()
            if before["State"]["Running"]:
                self.docker(["stop", "--time", "5", self.handle["id"]], timeout=15)
            stopped = self.owned()
            original = getattr(self, "original", None)
            current = process_identity(original["pid"]) if original else None
            ended = original is not None and (current is None or current["starttime"] != original["starttime"] or current["state"] in {"Z", "X"})
            confirmed = stopped["State"]["Running"] is False and stopped["State"]["Pid"] == 0 and ended
            self.cleanup["attempts"].append({"at": now(), "handle": self.handle, "before_state": before["State"],
                "stopped_state": stopped["State"], "original": original, "current": current, "confirmed": confirmed})
            if not confirmed:
                raise RuntimeError("original inventory process stop is not confirmed")
            self.docker(["rm", self.handle["id"]])
            absent = self.docker(["inspect", self.handle["id"]], allowed_failure=True)
            expected = "Error: No such object: " + self.handle["id"]
            removed = absent.returncode == 1 and absent.stdout.strip() == b"[]" and absent.stderr.decode().strip() == expected
            self.cleanup["attempts"].append({"at": now(), "exact_id_absence_confirmed": removed})
            self.cleanup["confirmed"] = removed
        except Exception as exc:
            self.cleanup["attempts"].append({"at": now(), "confirmed": False, "error_type": type(exc).__name__})
            self.cleanup["confirmed"] = False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--job", type=Path, required=True)
    args = parser.parse_args()
    started, begin = now(), time.monotonic()
    signal.signal(signal.SIGALRM, lambda *_: (_ for _ in ()).throw(TimeoutError("bounded operator job expired")))
    signal.alarm(600)
    job = Job(args.job)
    result = {"schema": "d4-builder-tool-image/v1", "started_at": started, "session": SESSION,
        "job_directory": str(args.job), "project_or_sdist_executed": False,
        "limitations": ["This prepares only five official tool wheels; it proves no project or sdist build.",
            "Docker build used --rm/--force-rm and returned synchronously; inventory process cleanup is independently recorded."]}
    try:
        result.update(job.prepare())
    except Exception as exc:
        result["error_type"] = type(exc).__name__
    finally:
        signal.alarm(0)
        job.close()
        result["cleanup"] = job.cleanup
        result["finished_at"] = now()
        result["machine_elapsed_seconds"] = round(time.monotonic() - begin, 6)
        result["completed"] = "image_id" in result and "error_type" not in result and job.cleanup["confirmed"]
        save(args.job / "result.json", result)
    print(json.dumps({"completed": result["completed"], "image_id": result.get("image_id"), "job_directory": str(args.job),
        "cleanup_confirmed": job.cleanup["confirmed"], "error_type": result.get("error_type")}))
    return 0 if result["completed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
