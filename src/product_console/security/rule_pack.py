# 基础规则包的固定原字节检查，加载和inspect不运行引擎或证明规则效果。
"""Original, pinned rules. Inspection reads bytes only; never runs Semgrep."""
from pathlib import Path
from ..local_projects import ordinary, read_json
from .contracts import digest

ID = "security-baseline/0.1.0"
SHA256 = "0f387cd11f7685e410e864254b2fe84713c30e24a09e467248cb1fbf463a544e"


def folder(root):
    return ordinary(Path(root) / "rules/security-baseline/0.1.0")


# 核manifest固定摘要、具名版本与唯一登记配置的原件大小／摘要，未知制品拒绝。
def load(root):
    base = folder(root)
    raw = ordinary(base / "manifest.json").read_bytes()
    if len(raw) > 128 * 1024 or digest(raw) != SHA256:
        raise ValueError("RULE_PACK_MANIFEST_CHANGED")
    value = read_json(base / "manifest.json")
    if value["id"] != ID or value["engine_version"] != "1.179.0" or len(value["rules"]) != 8:
        raise ValueError("RULE_PACK_IDENTITY")
    for item in value["files"]:
        if item["path"] != "rules.json":
            raise ValueError("RULE_PACK_FILE_NOT_REGISTERED")
        content = ordinary(base / item["path"]).read_bytes()
        if len(content) != item["bytes"] or digest(content) != item["sha256"]:
            raise ValueError("RULE_PACK_FILE_CHANGED")
    return value


# ready只代表字节身份可核；语法／效果验收仍独立，缺件不启用替代包。
def inspect(root):
    try:
        value = load(root)
        return {"id": ID, "sha256": SHA256, "ready": True, "rules": value["rules"],
                "validation": "规则已编写，实际引擎验收未执行；字节一致不等于规则有效。"}
    except (OSError, ValueError, KeyError, TypeError):
        return {"id": ID, "sha256": SHA256, "ready": False, "rules": [],
                "validation": "规则包缺失或字节身份不符，未启用其他规则。"}
