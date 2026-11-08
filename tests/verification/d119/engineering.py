"""D119沿用逐方法JUnit执行器，追加准确M接收/typed适配/原件记录工程组。"""
from verification.d118 import engineering as base

# 只扩本进程列表，不改D118源文件、旧日志或旧成绩；不运行E原生资料。
base.MODULES = base.MODULES + ['verification.d119.test_engine_i2_handoffs',
    'verification.d119.test_engine_kernel_bridge', 'verification.d119.test_engine_kernel_records']

if __name__ == '__main__': raise SystemExit(base.main())
