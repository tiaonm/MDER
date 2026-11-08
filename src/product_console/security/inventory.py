# 把提交源码当有界静态材料读；语言与框架线索不等于已识别真实部署或执行能力。
"""Read source as bounded data only; never import, install or collect tests."""
import ast
import json
from pathlib import PurePosixPath

VERSION = "security-source-inventory/v1"
LANGUAGES = {"python": {".py"}, "javascript": {".js", ".jsx", ".mjs", ".cjs"},
             "typescript": {".ts", ".tsx"}, "java": {".java"}, "go": {".go"},
             "rust": {".rs"}, "php": {".php"}, "c-cpp": {".c", ".h", ".cpp", ".hpp"}}


# 文件清单先计语言和依赖，配置声明及Python导入仅作线索；不安装、导入项目或收集测试。
# Python文件／字节／节点预算独立计数；超界保留清单与警告，展示截断不等于来源覆盖完整。
def analyze(entries, reader):
    groups = {key: [] for key in LANGUAGES}
    dependencies, facts, warnings = [], [], []
    frameworks, python_count, python_bytes = {}, 0, 0

    def reference(entry, line=1):
        return {"path": entry["path"], "sha256": entry["sha256"], "line": line}

    for entry in entries:
        path = PurePosixPath(entry["path"])
        for language, extensions in LANGUAGES.items():
            if path.suffix.lower() in extensions:
                groups[language].append(reference(entry))
        if path.name in {"requirements.txt", "package-lock.json"}:
            dependencies.append(reference(entry))
        if path.name == "package.json":
            if entry["bytes"] > 256 * 1024:
                warnings.append(entry["path"] + "：配置超出256KiB解析预算。")
                continue
            try:
                value = json.loads(reader(entry))
                if type(value) is not dict:
                    raise ValueError("object")
                for field in ("dependencies", "devDependencies"):
                    declared = value.get(field, {})
                    if type(declared) is not dict:
                        raise ValueError("dependencies")
                    for name in ("express", "koa", "fastify", "next", "react", "@angular/core"):
                        if name in declared:
                            frameworks.setdefault(name, []).append(reference(entry))
                facts.append({"label": "Node.js项目清单", "value": entry["path"],
                              "classification": "material_declaration", "sources": [reference(entry)]})
            except (ValueError, UnicodeError, RecursionError):
                warnings.append(entry["path"] + "：配置格式无法按支持方式读取；没有执行脚本。")
        if path.suffix.lower() == ".py":
            if python_count >= 60 or entry["bytes"] > 256 * 1024 or python_bytes + entry["bytes"] > 2 * 1024 * 1024:
                if "Python框架线索解析超出预算，剩余源码仅按文件清单识别。" not in warnings:
                    warnings.append("Python框架线索解析超出预算，剩余源码仅按文件清单识别。")
                continue
            python_count += 1
            python_bytes += entry["bytes"]
            try:
                raw = reader(entry)
                tree = ast.parse(raw.decode("utf-8-sig"))
                for count, node in enumerate(ast.walk(tree)):
                    if count >= 20000:
                        warnings.append(entry["path"] + "：语法节点预算到限，框架线索不完整。")
                        break
                    modules = ([alias.name for alias in node.names] if isinstance(node, ast.Import)
                               else [node.module or ""] if isinstance(node, ast.ImportFrom) else [])
                    for module in modules:
                        name = module.split(".")[0]
                        if name in {"django", "flask", "fastapi"}:
                            frameworks.setdefault(name, []).append(reference(entry, node.lineno))
            except (SyntaxError, UnicodeError, ValueError, RecursionError):
                warnings.append(entry["path"] + "：未完成语法线索读取，文件仍在快照中。")
    if len(dependencies) > 100:
        warnings.append("依赖文件来源引用只展示前100项，完整纳入文件仍在来源清单中。")
    languages = [{"id": key, "file_count": len(refs), "sources": refs[:10],
                  "detection_scope": "首批候选" if key in {"python", "javascript"} else "仅识别，未接入检测"}
                 for key, refs in groups.items() if refs]
    return {"schema": VERSION, "languages": languages,
            "frameworks": [{"name": name, "sources": refs[:10], "classification": "static_hint"}
                           for name, refs in sorted(frameworks.items())],
            "dependency_files": dependencies[:100], "dependency_file_count": len(dependencies),
            "facts": facts[:100], "warnings": warnings[:100], "warning_count": len(warnings),
            "warning_display_truncated": len(warnings) > 100,
            "limits": {"framework_python_files": 60, "framework_python_bytes": 2 * 1024 * 1024,
                       "framework_python_files_attempted": python_count, "dependency_refs": 100},
            "limitations": ["语言来自文件清单，框架来自声明或导入语法，不证明实际运行环境。",
                            "当前没有执行源码、安装依赖、运行引擎或确认任何漏洞。",
                            "业务角色、权限预期、需求和实际部署条件尚未确认。",
                            "只覆盖实际提交文件；未选择、排除及解析预算外内容继续保留缺口。"]}
