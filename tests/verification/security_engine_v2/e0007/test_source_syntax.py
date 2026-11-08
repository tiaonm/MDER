"""逐一解析本轮维护源码语法；不导入完整引擎，不冒充原生运行。"""
import ast
from pathlib import Path
import unittest


PRODUCTION = (
    'semantics/bindings.py', 'semantics/static_exports.py',
    'rules/commonjs.py', 'rules/bindings.py', 'rules/capabilities.py',
    'rules/arguments.py', 'rules/evidence.py', 'rules/engine.py',
    'project/build.py', 'development/__init__.py', 'development/catalogue.py',
    'experience/__init__.py', 'experience/types.py', 'experience/compiler.py',
    'experience/evaluation.py', 'experience/m_adapter.py',
)


class AuthoredSourceSyntaxTests(unittest.TestCase):
    def test_all_sixteen_authored_production_sources_parse_without_import(self):
        root = Path(__file__).resolve().parents[4] / 'src' / 'security_engine'
        for relative in PRODUCTION:
            with self.subTest(source=relative):
                path = root / relative
                self.assertLess(path.stat().st_size, 1048576)
                ast.parse(path.read_text(encoding='utf-8-sig'), filename=str(path))
