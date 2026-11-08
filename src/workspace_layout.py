"""Resolve current workspace sources without rewriting historical path identities.

Only maintained working-tree reads use this mapping. Release members, evidence,
recipe keys and container paths keep their recorded names and byte checks.
"""
from pathlib import Path, PurePosixPath


_WORKING_PREFIXES = {
    "product_console": ("src", "product_console"),
    "security_engine": ("src", "security_engine"),
    "engine_protocol": ("src", "engine_protocol"),
    "platform": ("apps", "quality"),
    "verification": ("tests", "verification"),
    "frontend": ("apps", "frontend"),
}


def workspace_root(source_file):
    """Find this project's root markers from a maintained source file."""
    source = Path(source_file).resolve()
    start = source if source.is_dir() else source.parent
    for candidate in (start, *start.parents):
        if (candidate / "AGENTS.md").is_file() and (candidate / "DEVELOPMENT.md").is_file():
            return candidate
    raise ValueError("WORKSPACE_ROOT_MARKERS_MISSING")


def working_path(root, logical):
    """Locate a trusted logical source path in the current working tree only.

    Do not apply this function to a member of an archived release or to a
    historical record merely because its path shares one of these prefixes.
    """
    name = str(logical).replace("\\", "/")
    parts = PurePosixPath(name).parts
    if (not parts or name.startswith("/") or ":" in name
            or any(part in ("", ".", "..") for part in name.split("/"))):
        raise ValueError("WORKING_SOURCE_PATH_INVALID")
    prefix = _WORKING_PREFIXES.get(parts[0], (parts[0],))
    # 保留调用方的ordinary/regular_path检查，不用resolve提前跨过重解析点。
    return Path(root).joinpath(*prefix, *parts[1:])
