# 用户工具准备入口，应用启动不调用；状态读取与显式下载分开。
"""User entry point; never invoked by application startup."""
import argparse
import json
from pathlib import Path

from . import osv_tool
from ..store import StoreError


# install缺--execute只给说明，异常受限输出且保留部分文件；不代用户运行扫描或验收。
def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("install", "status"))
    parser.add_argument("--execute", action="store_true")
    from workspace_layout import workspace_root
    parser.add_argument("--root", type=Path, default=workspace_root(__file__))
    args = parser.parse_args()
    try:
        if args.action == "install" and not args.execute:
            result = {"prepared": False, "instruction": "由用户添加--execute下载固定工具；不会运行工具。"}
        else:
            result = osv_tool.install(args.root) if args.action == "install" else osv_tool.inspect(args.root)
        print(json.dumps(result, ensure_ascii=True))
        return 0
    except Exception as exc:
        print(json.dumps({"prepared": False, "error": exc.code if isinstance(exc, StoreError) else type(exc).__name__,
                          "message": exc.message if isinstance(exc, StoreError) else "Tool preparation not confirmed; partial files retained."}, ensure_ascii=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
