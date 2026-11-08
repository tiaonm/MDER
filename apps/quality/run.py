# D1本地CLI薄入口；只定位同目录src并转交main，不恢复旧开工包。
"""Local D1 entrypoint. Keep imports from writing into the frozen release."""
import sys
from pathlib import Path

# 避免加载冻结版时写__pycache__而改变发布文件集合；源码注释工作本身不执行此入口。
sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from quality_platform.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
