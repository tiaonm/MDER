# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Task-local, pinned SSH transport for the approved D5 SP03-a lab.

This operator helper is outside the platform release. It does not accept project
YAML, grant business execution authority, or disable SSH host-key checking.
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import ipaddress
import json
from pathlib import Path
import subprocess
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[3]
ACCESS = ROOT / "runtime/d4/access/session-6a76cca0b89a"


def run_python(script: str, *, label: str, timeout_seconds: int = 30) -> dict:
    if not label or any(c not in "abcdefghijklmnopqrstuvwxyz0123456789-_" for c in label):
        raise ValueError("invalid diagnostic label")
    config = json.loads((ACCESS / "access.json").read_text(encoding="utf-8"))
    host = config["host"]
    if host != "192.168.199.130" or not ipaddress.ip_address(host).is_private:
        raise ValueError("only the user-designated private Kali endpoint is allowed")
    if config.get("server_host_key_source") != "user-confirmed guest console output":
        raise ValueError("guest host-key confirmation is missing")
    argv = [r"C:\Windows\System32\OpenSSH\ssh.exe", "-F", "none",
            "-i", str(ACCESS / "id_ed25519"), "-o", "IdentitiesOnly=yes",
            "-o", "BatchMode=yes", "-o", "KexAlgorithms=curve25519-sha256",
            "-o", "StrictHostKeyChecking=yes", "-o",
            "UserKnownHostsFile=" + str(ACCESS / "known_hosts"),
            "-o", "ConnectTimeout=5", config["username"] + "@" + host,
            "/usr/bin/python3 -B -"]
    directory = ROOT / "runtime/d5/sp03a/environment" / (
        datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + label + "-" + uuid4().hex[:8])
    directory.mkdir(parents=True, exist_ok=False)
    started_at = datetime.now(timezone.utc).isoformat()
    try:
        result = subprocess.run(argv, input=script.encode("utf-8"), capture_output=True,
                                timeout=timeout_seconds)
        stdout, stderr = result.stdout, result.stderr
        body = {"exit_code": result.returncode, "timed_out": False}
    except subprocess.TimeoutExpired as exc:
        stdout, stderr = exc.stdout or b"", exc.stderr or b""
        body = {"exit_code": None, "timed_out": True}
    (directory / "stdout.txt").write_bytes(stdout)
    (directory / "stderr.txt").write_bytes(stderr)
    body.update(started_at=started_at, finished_at=datetime.now(timezone.utc).isoformat(),
                script_sha256=hashlib.sha256(script.encode("utf-8")).hexdigest(),
                endpoint=host, server_host_key_fingerprint=config["server_host_key_fingerprint"],
                label=label)
    (directory / "transport.json").write_text(
        json.dumps(body, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {**body, "stdout": stdout.decode("utf-8", errors="replace"),
            "stderr": stderr.decode("utf-8", errors="replace"), "diagnostics": str(directory)}
