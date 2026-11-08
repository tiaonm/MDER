# 原E0002实现身份与解析依赖约定；常量存在不证明当前解释器、wheel或原生ABI已经核验。
"""E0002 authoring identity; constants do not attest an installed environment."""

ENGINE_ID = "security-engine"
ENGINE_VERSION = "0.1.0-rc1"
IR_VERSION = "e1-syntax/1"
INDEX_VERSION = "e1-index/1"
PUBLIC_PACKAGE_VERSION = "0.1.0-rc1"
PUBLIC_PROTOCOL_VERSION = "1.0.0-rc1"
PUBLIC_BASELINE = "B1-D56/1"
D58_BINDING_SHA256 = "eeb01e22b9c5425803d306309783575eaf44fcc33b8763eddd8436a6c3e7002f"
# 精确运行环境与目标源码可声明的语法版本分开；支持Python3.8语法不等于可任意换宿主解释器。
PYTHON_VERSION = (3, 12, 16)
TREE_SITTER_VERSION = "0.25.2"
JAVASCRIPT_VERSION = "0.25.0"
TREE_SITTER_MIN_ABI = 13
TREE_SITTER_MAX_ABI = 15
JAVASCRIPT_ABI = 15
PYTHON_FRONTEND_ID = "python-ast"
JAVASCRIPT_FRONTEND_ID = "javascript-tree-sitter"
FRONTEND_VERSION = ENGINE_VERSION
PYTHON_SYNTAX = tuple("python-3." + str(n) for n in range(8, 13))
JAVASCRIPT_SYNTAX = ("javascript-esm", "javascript-commonjs", "javascript-jsx")
# 固定分发包摘要供实际准备／准入核对，不在导入时安装或联网下载。
WHEEL_SHA256 = (
    ("tree-sitter", "b43a9e4c89d4d0839de27cd4d6902d33396de700e9ff4c5ab7631f277a85ead9"),
    ("tree-sitter-javascript", "9dc04ba91fc8583344e57c1f1ed5b2c97ecaaf47480011b92fbeab8dda96db75"),
)
