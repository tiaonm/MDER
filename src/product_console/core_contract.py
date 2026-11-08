# 产品层复用RC7的核心校验器：先核固定基线原件和指定文件摘要，再以独立模块名加载。
# 注释工作树不替代releases中的受保护实现；核心字典、权限及状态规则仍来自原发布。
"""Load unchanged core validators from the protected RC7 platform release."""
from __future__ import annotations
import importlib
import json
from hashlib import sha256
from pathlib import Path
import sys
import threading
import types

LOCK = threading.Lock()
BASELINE_SHA256 = "8c7a543276fb7896e042483fa8d8161a278685d3370a599e76a2f188f2c3cb53"


# 返回RC7的D2/D3校验模块、对象写权限及本次读取的文件摘要。
# 要求-B避免在冻结目录产生pyc；基线摘要或任一必需文件不符立即拒绝。
# 包名前缀绑定实际发布路径，锁住sys.modules初始化，避免不同根目录的核心实现混用。
def load(root):
    if not sys.dont_write_bytecode:
        raise ValueError("D12_PYTHON_B_REQUIRED")
    root = Path(root).resolve()
    release = root / "releases/platform-0.4.0rc7"
    raw = (root / "runtime/d4/baselines/platform-0.4.0rc7.json").read_bytes()
    if sha256(raw).hexdigest() != BASELINE_SHA256:
        raise ValueError("D12_PROTECTED_CORE_BASELINE_CHANGED")
    expected = json.loads(raw)["files"]
    names = ["contracts/core_dictionary.v0.json", "contracts/state_contract.v0.json", "contracts/object_write_permissions.v0.json",
             "src/quality_platform/d2_contract.py", "src/quality_platform/d3_contract.py", "src/quality_platform/d2_common.py"]
    digests = {}
    for name in names:
        value = sha256((release / name).read_bytes()).hexdigest()
        if value != expected[name]:
            raise ValueError("D12_PROTECTED_CORE_BYTES_CHANGED")
        digests[name] = value
    prefix = "_d12_frozen_core_" + sha256(str(release).encode()).hexdigest()[:12]
    with LOCK:
        if prefix not in sys.modules:
            package = types.ModuleType(prefix)
            package.__path__ = [str(release / "src/quality_platform")]
            sys.modules[prefix] = package
        d2 = importlib.import_module(prefix + ".d2_contract")
        d3 = importlib.import_module(prefix + ".d3_contract")
    permissions = json.loads((release / "contracts/object_write_permissions.v0.json").read_text(encoding="utf-8-sig"))
    return d2, d3, permissions, digests
