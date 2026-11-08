# 外部D6工具薄入口，仅定位自身src并转交runner；没有--execute时是否无任务I/O由runner契约负责。
"""D6 external analysis entry; default performs no task I/O."""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).absolute().parent / "src"))
from d6_advisory.runner import main
if __name__ == "__main__":
    raise SystemExit(main())
