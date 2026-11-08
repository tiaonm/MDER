"""Pinned SSH operator for the approved D7 lab; never logs credential values."""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from uuid import uuid4

HOST = "192.168.199.130"
HOST_KEY = "SHA256:ZXTHZrn4NmEEiDyvbuG02LZEJsAXh0XKMiD1EGYoy2w"
SSH = r"C:\Windows\System32\OpenSSH\ssh.exe"
KEYGEN = r"C:\Windows\System32\OpenSSH\ssh-keygen.exe"
METHOD = "d7-sqli-boolean-sqlite-v1"


def now():
    return datetime.now(timezone.utc).isoformat()


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def write_json(path: Path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(value, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())


def safe_relative(value):
    if not isinstance(value, str) or not value or any(c in value for c in ("\\", ":", "%", "\x00")):
        raise ValueError("invalid relative evidence path")
    p = PurePosixPath(value)
    if p.is_absolute() or any(c in (".", "..", "") for c in value.split("/")):
        raise ValueError("invalid relative evidence path")
    return p


def verify_release(release: Path, baseline: Path):
    manifest = json.loads(baseline.read_text(encoding="utf-8"))
    expected = manifest["files"]
    actual = {p.relative_to(release).as_posix(): digest(p.read_bytes())
              for p in release.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
    if actual != expected:
        raise ValueError("release full file set or hash mismatch")
    return manifest


def transport(workspace: Path, release: Path, payload: dict, label: str, timeout=45):
    if not re.fullmatch(r"[a-z0-9-]{1,72}", label):
        raise ValueError("invalid transport label")
    key_value = os.environ.get("D7_SSH_KEY")
    hosts_value = os.environ.get("D7_KNOWN_HOSTS")
    if not key_value or not hosts_value:
        raise RuntimeError("blocked: D7_SSH_KEY and D7_KNOWN_HOSTS references must resolve")
    try:
        key = Path(key_value).resolve(strict=True)
        hosts = Path(hosts_value).resolve(strict=True)
    except OSError:
        raise RuntimeError("blocked: SSH file reference is unavailable") from None
    if not key.is_file() or not hosts.is_file():
        raise RuntimeError("blocked: credential reference is not a regular file")
    check = subprocess.run([KEYGEN, "-lf", str(hosts)], capture_output=True, timeout=5)
    fingerprints = [line.split()[1] for line in check.stdout.decode("utf-8", "replace").splitlines() if len(line.split()) >= 2]
    if check.returncode or fingerprints != [HOST_KEY]:
        raise RuntimeError("blocked: known_hosts fingerprint is not the user-confirmed host key")
    guest_raw = (release / "guest.py").read_bytes()
    encoded_source = base64.b64encode(guest_raw).decode("ascii")
    encoded_payload = base64.b64encode(json.dumps(payload, ensure_ascii=False).encode("utf-8")).decode("ascii")
    script = ("import base64,json\nns={'__name__':'d7_remote_guest'}\n"
              f"exec(compile(base64.b64decode('{encoded_source}'),'d7-frozen-guest.py','exec'),ns)\n"
              f"payload=json.loads(base64.b64decode('{encoded_payload}'))\n"
              "print(json.dumps(ns['main'](payload),ensure_ascii=False))\n")
    argv = [SSH, "-T", "-F", "none", "-i", str(key), "-o", "IdentitiesOnly=yes",
            "-o", "BatchMode=yes", "-o", "KexAlgorithms=curve25519-sha256",
            "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + str(hosts),
            "-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "GlobalKnownHostsFile=none", "-o", "UpdateHostKeys=no",
            "-o", "ForwardAgent=no", "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=5",
            "root@" + HOST, "/usr/bin/python3 -B -"]
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-")
    folder = workspace / "runtime/d7/transport" / (stamp + label + "-" + uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    started = now()
    try:
        proc = subprocess.run(argv, input=script.encode("utf-8"), capture_output=True, timeout=timeout)
        stdout, stderr, rc, expired = proc.stdout, proc.stderr, proc.returncode, False
    except subprocess.TimeoutExpired as exc:
        stdout, stderr, rc, expired = exc.stdout or b"", exc.stderr or b"", None, True
    # OpenSSH may mention a filename on an operational error. Do not export its resolved value.
    for secret_ref in (str(key), str(hosts)):
        stderr = stderr.replace(secret_ref.encode("utf-8"), b"<credential-file-reference>")
    (folder / "stdout.json").write_bytes(stdout)
    (folder / "stderr.txt").write_bytes(stderr)
    record = {"schema": "d7-ssh-transport/v1", "started_at": started, "finished_at": now(),
              "host": HOST, "user": "root", "host_key_fingerprint": HOST_KEY,
              "identity_file_ref": "env:D7_SSH_KEY", "known_hosts_file_ref": "env:D7_KNOWN_HOSTS",
              "guest_code_sha256": digest(guest_raw), "payload_sha256": digest(json.dumps(payload, ensure_ascii=False).encode("utf-8")),
              "exit_code": rc, "timed_out": expired, "label": label}
    write_json(folder / "transport.json", record)
    if rc != 0 or expired:
        raise RuntimeError("SSH operation failed or unknown; preserved transport: " + folder.relative_to(workspace).as_posix())
    value = json.loads(stdout.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("guest returned invalid object")
    return value, folder


def save_collected(destination: Path, value: dict):
    files = value.get("files")
    if not isinstance(files, dict) or not 1 <= len(files) <= 128:
        raise ValueError("invalid collected file count")
    total = 0
    validated = {}
    for name, item in files.items():
        safe_relative(name)
        raw = base64.b64decode(item["base64"], validate=True)
        total += len(raw)
        if total > 8 * 1024 * 1024 or digest(raw) != item["sha256"]:
            raise ValueError("collected evidence hash or byte budget mismatch")
        validated[name] = raw
    destination.mkdir(parents=True, exist_ok=False)
    for name, raw in validated.items():
        path = destination / name
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as handle:
            handle.write(raw)
    return destination


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("preflight", "prepare", "case", "collect"))
    parser.add_argument("--workspace", type=Path, default=Path.cwd())
    parser.add_argument("--release", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--profile", type=Path)
    parser.add_argument("--case", choices=("V", "N", "F", "I"))
    parser.add_argument("--analysis-id")
    parser.add_argument("--retest-of")
    args = parser.parse_args(argv)
    workspace, release = args.workspace.resolve(), args.release.resolve()
    if args.phase == "preflight":
        if not args.profile:
            parser.error("preflight requires the declared dedicated profile")
        preflight_profile = json.loads(args.profile.read_text(encoding="utf-8"))
        value, folder = transport(workspace, release, {"phase": "preflight", "root": preflight_profile["root"],
                                  "session": preflight_profile["session"]}, "readonly-preflight")
        print(json.dumps({"preflight": value, "record": folder.relative_to(workspace).as_posix()}, ensure_ascii=False))
        return
    if not args.baseline or not args.profile:
        parser.error("all mutations require frozen release baseline and profile")
    manifest = verify_release(release, args.baseline)
    profile = json.loads(args.profile.read_text(encoding="utf-8"))
    session = profile["session"]
    if not re.fullmatch(r"[0-9a-f]{12}", session) or profile["root"] != "/srv/quality-platform-d7-" + session:
        raise ValueError("invalid dedicated remote root")
    if profile["ssh"] != {"host": HOST, "user": "root", "port": 22, "host_key_fingerprint": HOST_KEY,
                          "identity_file_ref": "env:D7_SSH_KEY", "known_hosts_file_ref": "env:D7_KNOWN_HOSTS"}:
        raise ValueError("SSH profile mismatch")
    common = {"phase": args.phase, "root": profile["root"], "session": session,
              "image": profile["image"], "method_id": METHOD,
              "source_baseline_sha256": digest(args.baseline.read_bytes()),
              "profile_sha256": digest(args.profile.read_bytes()),
              "approval_sha256": profile["approval_sha256"], "tool_version": manifest["version"]}
    if args.phase == "prepare":
        common["baseline"] = {"base64": base64.b64encode(args.baseline.read_bytes()).decode("ascii"), "sha256": digest(args.baseline.read_bytes())}
        common["profile"] = {"base64": base64.b64encode(args.profile.read_bytes()).decode("ascii"), "sha256": digest(args.profile.read_bytes())}
        common["files"] = {name: {"base64": base64.b64encode((release / name).read_bytes()).decode("ascii"), "sha256": h}
                           for name, h in manifest["files"].items()}
        value, folder = transport(workspace, release, common, "prepare", timeout=90)
        write_json(workspace / "runtime/d7/preparation.json", value)
    else:
        if not args.case or not args.analysis_id or not re.fullmatch(r"d7-[vnfi]-[0-9a-f]{12}", args.analysis_id):
            parser.error("a declared case and bounded analysis-id are required")
        if args.analysis_id.split("-")[1] != args.case.lower():
            raise ValueError("case and analysis-id mismatch")
        config = profile["cases"][args.case]
        inputs = {}
        for name, ref in profile["project_inputs"].items():
            if name not in {"startup.yaml", "business_rules.yaml", "identity_data.yaml"}:
                raise ValueError("only the three declarative project inputs are allowed")
            path = workspace / str(safe_relative(ref["path"]))
            raw = path.read_bytes()
            if digest(raw) != ref["sha256"]:
                raise ValueError("project input snapshot mismatch")
            inputs[name] = {"base64": base64.b64encode(raw).decode("ascii"), "sha256": digest(raw)}
        if len(inputs) != 3:
            raise ValueError("all three project inputs are required")
        common.update(case_id=args.case, analysis_id=args.analysis_id,
                      instance_nonce=digest((session + args.analysis_id).encode())[:32],
                      query_module=config["query_module"], trace_delivery=config["trace_delivery"],
                      retest_of=args.retest_of, inputs=inputs)
        if args.phase == "case":
            if args.case == "F" and not args.retest_of:
                raise ValueError("fixed case must bind original V analysis")
            value, folder = transport(workspace, release, common, "case-" + args.case.lower(), timeout=330)
            write_json(workspace / "runtime/d7/operations" / (args.analysis_id + ".json"), value)
        else:
            value, folder = transport(workspace, release, common, "collect-" + args.case.lower(), timeout=45)
            output = save_collected(workspace / "runtime/d7/cases" / args.analysis_id, value)
            print(json.dumps({"collected": output.relative_to(workspace).as_posix(), "files": len(value["files"])}, ensure_ascii=False))
            return
    print(json.dumps({"result": value, "transport": folder.relative_to(workspace).as_posix()}, ensure_ascii=False))


if __name__ == "__main__":
    main()
