# 版本与制品身份登记不自动准备环境；规则登记、适配实现、验收与执行分别表达。
"""Frozen upstream identities; importing does not download or inspect Docker."""
from pathlib import Path
from workspace_layout import working_path
from .contracts import encoded, digest

NODE_VERSION = "22.23.4"
NODE_TAR = {"filename": "node-v22.23.4-linux-x64.tar.xz",
            "url": "https://nodejs.org/dist/v22.23.4/node-v22.23.4-linux-x64.tar.xz",
            "sha256": "1805bcd35e6815559bd2eb97db438d3fdb0eb3a5e6a977b7c1badca76337e9ce"}
BASE_INDEX = "sha256:4b150b48b4116e2a22f2c39cc27025fbf4f153e2078fd3b14d159fdb5c7279da"
BASE_MANIFEST = "sha256:9f0dde62d10e7ff7a310ecaebd66225f6b46c17e6cb778449a77b05d3541bea2"
BASE_CONFIG = "sha256:c469fbffcbb0086ddfb92598192d3e09eab25f2d81b9750a00f77f0910fed744"
BASE_IMAGE = "docker.io/library/node@" + BASE_MANIFEST
ORIGIN = "http://127.0.0.1:13080"
PROFILE = "http-header-passive/v1"
MATERIAL_PROFILE = "http-response-materials/v2"
RULE_REFS = ("10021", "10038-1", "10010")
RULE_LABELS = {"10021": "内容类型保护头配置", "10038-1": "CSP响应头存在性", "10010": "Cookie的HttpOnly属性"}
PLUGIN_IDS = ("10021", "10038", "10010")
RECIPE_FILES = ("product_console/security/http_versions.py",
                "product_console/security/http_worker.mjs",
                "product_console/security/http_prepare.py",
                "product_console/security/http_tool.py",
                "product_console/security/http_contracts.py",
                "product_console/security/adapters/zap_http.py",
                "product_console/security/adapters/http_materials.py",
                "product_console/security/http_header_checks.py",
                "product_console/security/http_tasks.py",
                "product_console/security/docker_cli.py",
                "实施记录/D30_准备制品清单.json")


# 摘要来自实际配方成员字节与路径列表；源码注释变化也产生新配方身份，旧回执不会静默继承。
def recipe(root):
    from ..local_projects import ordinary
    items = []
    for name in RECIPE_FILES:
        raw = ordinary(working_path(root, name)).read_bytes()
        items.append({"path": name, "bytes": len(raw), "sha256": digest(raw)})
    return {"files": items, "sha256": digest(encoded(items))}


# 目录描述限定材料方法，execution_enabled=False不是方法已经运行或动态全站覆盖。
def catalog():
    return {"id": "http-materials", "name": "HTTP响应材料：ZAP与平台头部规则",
            "version": "2.0.0", "adapter_version": "1.0.0", "method": MATERIAL_PROFILE,
            "plan_schema": "security-http-plan/v2",
            "components": [{"id":"zap-http-passive","version":"2.17.0","rule_package":"pscanrules/77"},
                           {"id":"platform-http-headers","version":"1.0.0","rule_package":"platform-http-headers/1.0.0"}],
            "registered": True, "adapter_implemented": True, "acceptance": "未验收",
            "execution_enabled": False, "node_version": NODE_VERSION,
            "base_image": BASE_IMAGE, "base_index_digest": BASE_INDEX,
            "base_config_digest": BASE_CONFIG, "rules": list(RULE_REFS),
            "scope": "已脱敏响应头材料；不重放，不访问目标；不是完整在线动态检测"}

