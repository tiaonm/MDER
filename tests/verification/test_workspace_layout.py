"""目录迁移的普通工程回归，不运行目标、数据库或模型。"""
import importlib
from pathlib import Path
import unittest

from workspace_layout import workspace_root, working_path

ROOT = Path(__file__).resolve().parents[2]


class Layout(unittest.TestCase):
    # 根定位以真实标记为准，不能依赖源码固定父层数。
    def test_root_markers(self):
        self.assertEqual(workspace_root(__file__), ROOT)

    def test_packages_import_from_new_tree(self):
        for name, prefix in (("product_console", "src"), ("security_engine", "src"),
                             ("engine_protocol", "src"), ("quality_platform", "apps/quality/src")):
            module = importlib.import_module(name)
            self.assertTrue(Path(module.__file__).resolve().is_relative_to(ROOT / prefix))

    def test_source_mapping(self):
        self.assertEqual(working_path(ROOT, "product_console/server.py"), ROOT / "src/product_console/server.py")
        self.assertEqual(working_path(ROOT, "verification/d116/acceptance.py"), ROOT / "tests/verification/d116/acceptance.py")
        self.assertEqual(working_path(ROOT, "platform/src/quality_platform"), ROOT / "apps/quality/src/quality_platform")

    # 历史成员绝不通过当前源码映射冒充；它们继续由原件的摘要门负责。
    def test_historical_locations_unchanged(self):
        for name in ("runtime/d116", "releases/platform-0.4.0rc7", "规划/冻结计划", "rules/native-source"):
            self.assertEqual(working_path(ROOT, name), ROOT / name)

    def test_path_traversal_rejected(self):
        for name in ("../product_console", "product_console/../secret", "/product_console", "C:/product_console", "product_console//server.py", ""):
            with self.assertRaises(ValueError):
                working_path(ROOT, name)

    def test_schema_resources_still_pinned(self):
        from engine_protocol.schema_registry import schema_catalog, schema_document
        catalog = schema_catalog()
        self.assertTrue(catalog)
        for identity in catalog:
            self.assertIn("$defs", schema_document(identity))

    def test_all_layout_entries_exist(self):
        import json
        config = json.loads((ROOT / "config/workspace.json").read_text("utf-8"))
        for key in ("python", "source", "quality_source", "frontend", "checks", "documentation", "launcher"):
            self.assertTrue((ROOT / config[key]).exists(), key)

    def test_environment_root_helper(self):
        from product_console.environment import Environment
        value = Environment(workspace_root(importlib.import_module("product_console.environment").__file__))
        self.assertEqual(value.data, ROOT / "runtime/d9/postgres")

    def test_actual_cli_default_root_without_dispatch(self):
        from unittest.mock import patch

        class StopBeforeDispatch(Exception):
            pass

        # 截在parse_args处读取真实默认项，绝不进入prepare/start或数据库连接。
        def inspect_parser(parser, *args, **kwargs):
            self.assertEqual(parser._option_string_actions["--root"].default, ROOT)
            raise StopBeforeDispatch()

        for name in ("product_console.__main__", "product_console.server", "product_console.environment"):
            module = importlib.import_module(name)
            with patch("argparse.ArgumentParser.parse_args", autospec=True, side_effect=inspect_parser):
                with self.assertRaises(StopBeforeDispatch):
                    module.main()

    # 仅起本次随机端口的静态HTTP冒烟：存储明确为测试替身，绝不接原数据库。
    def test_actual_static_http_without_database(self):
        import threading
        import urllib.request
        from product_console.server import ConsoleServer

        class NoDatabaseStore:
            def healthy(self):
                return True

        server = ConsoleServer(("127.0.0.1", 0), ROOT, NoDatabaseStore())
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            for path in ("/", "/security", "/static/materials.js", "/static/security.js", "/static/ledger.js"):
                with urllib.request.urlopen(server.origin + path, timeout=5) as response:
                    self.assertEqual(response.status, 200)
                    self.assertTrue(response.read())
        finally:
            server.shutdown()
            server.server_close()
            thread.join(5)
        self.assertFalse(thread.is_alive())


if __name__ == "__main__":
    unittest.main()
