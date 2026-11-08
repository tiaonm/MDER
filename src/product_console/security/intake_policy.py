# 新安全导入策略独立于旧质量导入：按所选文件的pyvenv.cfg标记识别环境，不按env目录名猜。
"""New source intake rules, independent of the frozen legacy import policy."""
from copy import deepcopy

from ..local_projects import POLICY as LEGACY

VERSION = "security-intake-policy/v2"
LEGACY_VERSION = "security-intake-policy/v1"
ENVIRONMENT_MARKER = "pyvenv.cfg"


# 根目录就是虚拟环境时拒绝；子环境最多256个标记，仅表示路径声明，不检查可执行文件或运行环境。
def recognized_environment_roots(paths):
    """A directory called env is not evidence of a virtual environment.

    Use selected-path markers, not project names or executable inspection.
    Names are declarations from the selected file set, not runtime proof.
    """
    roots = set()
    for path in paths:
        parts = path.casefold().split("/")
        if parts[-1] != ENVIRONMENT_MARKER:
            continue
        if len(parts) == 1:
            raise ValueError("VIRTUAL_ENVIRONMENT_SELECTED_AS_PROJECT_ROOT")
        roots.add("/".join(parts[:-1]))
        if len(roots) > 256:
            raise ValueError("ENVIRONMENT_ROOT_LIMIT")
    return sorted(roots)


# 深拷贝旧排除项再生成v2规则，不修改旧POLICY；env普通业务目录不再一律排除。
def rules(asset_suffixes):
    result = {k: deepcopy(v) for k, v in LEGACY.items() if k.startswith("excluded_")}
    result["excluded_directories"] = [name for name in result["excluded_directories"] if name != "env"]
    result["excluded_suffixes"] = sorted(set(result["excluded_suffixes"]) | set(asset_suffixes))
    result["environment_detection"] = {"marker_name": ENVIRONMENT_MARKER, "root_marker": "reject",
                                       "basis": "selected-file-paths", "verified_runtime": False}
    return result


# 既保留旧凭据／制品排除，也排除实际标记的环境根后代；不会据此读取文件内容。
def excluded(path, asset_suffixes, environment_roots=()):
    parts = path.casefold().split("/")
    name = parts[-1]
    return (any(part in LEGACY["excluded_directories"] and part != "env" for part in parts)
            or name in LEGACY["excluded_names"]
            or any(name.startswith(prefix) for prefix in LEGACY["excluded_prefixes"])
            or any(name.endswith(suffix) for suffix in (*LEGACY["excluded_suffixes"], *asset_suffixes))
            or any(path.casefold().startswith(root + "/") for root in environment_roots))
