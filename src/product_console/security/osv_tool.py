# 固定OSV制品身份及用户显式安装；读取状态只核文件，不执行版本探测。
"""Pinned tool identity. Reading status never runs the executable."""
import hashlib
import os
from pathlib import Path
import urllib.request
import uuid
import time

from ..local_projects import ordinary, save_new
from .contracts import encoded, fail

VERSION = "2.7.0"
SHA256 = "9964ed64ec9a387391eb4cc006ad5c531154821aef29b793e02c448de4686438"
URL = "https://github.com/google/osv-scanner/releases/download/v2.7.0/osv-scanner_windows_amd64.exe"


def executable(root):
    return ordinary(Path(root) / "tools/security-engines/osv/2.7.0/osv-scanner.exe")


# 分块计算当前普通文件摘要，不信文件名、目录版本或banner。
def file_sha(path):
    value = hashlib.sha256()
    with ordinary(path).open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            value.update(block)
    return value.hexdigest()


# ready只基于制品摘要、大小和OS条件，实际执行验收不由此推定。
def inspect(root):
    path = executable(root)
    present = path.is_file()
    matches = present and path.stat().st_size <= 100 * 1024 * 1024 and file_sha(path) == SHA256
    return {"id": "osv-scanner", "version": VERSION, "expected_sha256": SHA256,
            "ready": bool(matches and os.name == "nt"), "hash_matches": bool(matches),
            "version_basis": "固定官方制品SHA256；没有执行版本探测",
            "reason": ("固定制品字节可核；用户实际运行尚待验收。" if matches else
                       "尚未准备固定OSV制品或制品摘要不一致，请由用户执行InstallTool。"),
            "execution_acceptance": "未替用户运行验收"}


# 既有字节冲突拒绝覆盖；下载限字节与期限，固定摘要符合才排他发布，部分原件保留。
def install(root):
    """Only an explicit user CLI invokes this; partial downloads are retained."""
    path = executable(root)
    if path.exists():
        if file_sha(path) != SHA256:
            fail("TOOL_CHANGED", "既有工具字节不匹配，未覆盖；请保留文件并反馈。", 409)
        return {"prepared": True, "reused": True, **inspect(root)}
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.parent / ("download-" + uuid.uuid4().hex + ".part")
    total = 0
    deadline = time.monotonic() + 300
    with urllib.request.urlopen(urllib.request.Request(URL, headers={"User-Agent": "SecurityProject/0.16"}), timeout=90) as response:
        with temporary.open("xb") as output:
            while block := response.read(1024 * 1024):
                total += len(block)
                if time.monotonic() > deadline:
                    fail("TOOL_TIMEOUT", "工具下载超过本次时间预算，保留部分文件。")
                if total > 100 * 1024 * 1024:
                    fail("TOOL_SIZE", "工具下载超过100MiB，保留部分文件。")
                output.write(block)
            output.flush()
            os.fsync(output.fileno())
    if file_sha(temporary) != SHA256:
        fail("TOOL_DIGEST", "下载字节未匹配固定摘要，保留原件且不启用。", 409)
    os.link(temporary, path)  # publish without overwriting any existing tool
    receipt = {"schema": "security-osv-tool/v1", "version": VERSION, "url": URL,
               "sha256": SHA256, "bytes": total, "executed": False,
               "signature_verification": "未另作签名验证", "download_original": temporary.name}
    save_new(path.parent / ("install-" + uuid.uuid4().hex + ".json"), encoded(receipt))
    return {"prepared": True, **inspect(root)}
