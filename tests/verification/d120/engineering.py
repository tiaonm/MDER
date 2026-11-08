"""M接线工程回归；不运行原生解析/目标/模型，逐方法结果沿既有执行器保存。"""
from verification.d118 import engineering as base
base.MODULES = base.MODULES + ['verification.d119.test_engine_i2_handoffs',
    'verification.d119.test_engine_kernel_bridge', 'verification.d119.test_engine_kernel_records',
    'verification.d120.test_native_candidate', 'verification.d120.test_native_wiring']
if __name__ == '__main__': raise SystemExit(base.main())
