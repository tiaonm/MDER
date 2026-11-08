"""真实项目修订沿原控制器与累计预算接续；不另造执行器或改旧预期。"""
from pathlib import Path
import sys
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[3]
for part in ('src','tests','tests/verification'):sys.path.insert(0,str(ROOT/part))
from verification.d127 import acceptance as previous

HOME=ROOT/'runtime/d128'


def main():
    # 只替换准确新制品/组合引用；旧4GiB/5秒、任务账本、CLI累计及实际判定全部沿用。
    with patch.multiple(previous,SCOPE=HOME/'frozen-inputs.json',ORACLES=HOME/'grading-oracles.json',
                        BINDING=HOME/'actual-binding.json'):
        return previous.main()


if __name__=='__main__':raise SystemExit(main())
