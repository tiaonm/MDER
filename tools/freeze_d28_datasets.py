"""Freeze existing model cases and upstream labels before any engine run."""
import csv
import hashlib
import io
import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
BASE = ROOT / "calibration/security-baseline-v1"
COMMIT = "f1291485808b66e20ddb6b01b10dc71b3df8c8ba"
UPSTREAM = BASE / ("third-party/owasp-python-" + COMMIT)
RULE_SHA = "0f387cd11f7685e410e864254b2fe84713c30e24a09e467248cb1fbf463a544e"


def entry(path, name=None):
    raw = path.read_bytes()
    return {"path": name or path.relative_to(ROOT).as_posix(), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def write(filename, value):
    raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    with (BASE / filename).open("xb") as stream:
        stream.write(raw)
    return hashlib.sha256(raw).hexdigest()


def main():
    files, origins, cases = [], {}, []
    model_root = ROOT / "verification/fixtures/d26_semgrep"
    for name in ("settings_positive.py", "settings_normal.py", "positive.js", "normal.js"):
        path = model_root / name
        target = "models/" + name
        files.append(entry(path, target))
        origins[target] = {"local_path": path.relative_to(ROOT).as_posix(), "origin": "project-authored-D26-frozen-models"}
        lines = path.read_text(encoding="utf-8").splitlines()
        for index, line in enumerate(lines):
            marker = re.search(r"(?:#|//)\s*(ruleid|ok):\s*([A-Z0-9.\-]+)", line)
            if marker:
                cases.append({"id": "model-" + marker[2].lower().replace(".", "-") + ("-positive" if marker[1] == "ruleid" else "-normal"),
                              "stratum": "declared-model-patterns", "path": target, "start_line": index + 2, "end_line": index + 2,
                              "rule_ids": [marker[2]], "expected": marker[1] == "ruleid",
                              "expected_source": {"kind": "preexisting-model-annotation", "line": index + 1,
                                                   "file_sha256": files[-1]["sha256"], "model_version": "security-baseline/0.1.0"},
                              "reason": "D26预先写入的具名模式正/正常对照；不是实际漏洞真值。"})
    csv_file = UPSTREAM / "expectedresults-0.1.csv"
    csv_sha = entry(csv_file)["sha256"]
    rows = list(csv.reader(io.StringIO(csv_file.read_text(encoding="utf-8"))))
    selected = []
    rule_map = {"78": "PY.PROCESS.SHELL-001", "89": "PY.SQL.DYNAMIC-001", "328": "PY.CRYPTO.WEAK-001"}
    for cwe, rule in rule_map.items():
        for expected in (True, False):
            eligible = sorted(((number, row) for number, row in enumerate(rows, 1)
                               if len(row) >= 4 and row[2].strip() == str(expected).lower() and row[3].strip() == cwe), key=lambda pair: pair[1][0])[:2]
            if len(eligible) != 2:
                raise ValueError("UPSTREAM_SELECTION_INCOMPLETE")
            for number, row in eligible:
                path = UPSTREAM / "testcode" / (row[0] + ".py")
                target = "owasp/testcode/" + path.name
                files.append(entry(path, target))
                origins[target] = {"local_path": path.relative_to(ROOT).as_posix(), "origin": "OWASP-Benchmark/BenchmarkPython", "commit": COMMIT}
                cases.append({"id": "owasp-" + row[0].lower(), "stratum": "owasp-upstream-labels", "path": target,
                              "start_line": 1, "end_line": len(path.read_bytes().splitlines()), "rule_ids": [rule],
                              "expected": expected, "cwe": "CWE-" + cwe,
                              "expected_source": {"kind": "upstream-csv", "commit": COMMIT,
                                                   "file_sha256": csv_sha, "line": number, "test_id": row[0]},
                              "reason": "上游原标签；规则映射在运行前固定。完整文件作为该测试单元，未启动应用。"})
                selected.append(row[0])
    common = {"schema": "security-calibration-dataset/v1", "version": "1.0.0", "scope": "platform_calibration_only",
              "references": [{"title": "Semgrep规则测试约定", "url": "https://docs.semgrep.dev/writing-rules/testing-rules"},
                             {"title": "指标公式", "url": "https://developers.google.com/machine-learning/crash-course/classification/accuracy-precision-recall"}],
              "limitations": ["有限、预选数据集；不代表实际用户项目或全部漏洞的检测准确率。",
                              "没有可靠预期、解析不完整、未纳入方法的单元不算TN或FN；另计覆盖。",
                              "匹配仅限具名规则/公告与位置，额外未标注观察不自动算真报或误报。"]}
    references = [entry(UPSTREAM / name) for name in ("expectedresults-0.1.csv", "LICENSE", "README.md")]
    references.append(entry(model_root / "README.md"))
    sast = {**common, "id": "sast-baseline-v1", "name": "首包模式与OWASP Python固定子集", "engine": "semgrep-ce",
            "expected_rule_pack_sha256": RULE_SHA, "source_files": sorted(files, key=lambda row: row["path"]), "file_origins": origins,
            "reference_files": references, "cases": cases,
            "strata": [{"id": "declared-model-patterns", "name": "项目具名模式对照（非第三方真值）", "expected_units": 16},
                       {"id": "owasp-upstream-labels", "name": "OWASP原标签有限子集", "expected_units": 12}],
            "selection": {"policy": "CWE78/89/328每类按测试ID排序取前2正例、前2正常对照；另纳入D26原16模式对照。",
                          "commit": COMMIT, "selected_test_ids": selected, "full_upstream_units": len(rows)-1,
                          "upstream_license": "GPL-3.0", "upstream_files_modified": False}}
    source_root = BASE / "sca"
    for path, content in ((source_root / "affected/requirements.txt", b"Django==4.1.7\n"),
                          (source_root / "fixed/requirements.txt", b"Django==4.1.10\n")):
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("xb") as output:
            output.write(content)
    sca_files = [entry(path, path.relative_to(source_root).as_posix()) for path in sorted(source_root.rglob("*.txt"))]
    sca = {**common, "id": "sca-django-cve-2023-36053", "name": "Django官方单公告版本对照", "engine": "osv-scanner",
           "expected_rule_pack_sha256": None, "source_files": sca_files,
           "file_origins": {row["path"]: {"local_path": (source_root / row["path"]).relative_to(ROOT).as_posix(), "origin": "project-authored-public-package-declaration"} for row in sca_files},
           "reference_files": [], "strata": [{"id": "django-official-advisory", "name": "CVE-2023-36053单公告对照", "expected_units": 2}],
           "selection": {"policy": "只评价官方公告的4.1分支旧声明与修复声明；不声称修复声明没有其他公告。"},
           "cases": [{"id": "django-4-1-7", "stratum": "django-official-advisory", "path": "affected/requirements.txt", "expected": True,
                       "package": {"name": "django", "ecosystem": "PyPI", "version": "4.1.7"}, "advisory_ids": ["CVE-2023-36053"],
                       "expected_source": {"kind": "maintainer-security-release", "date": "2023-07-03"}, "reason": "官方4.1分支受影响、4.1.10修复；仅针对该编号。"},
                     {"id": "django-4-1-10", "stratum": "django-official-advisory", "path": "fixed/requirements.txt", "expected": False,
                       "package": {"name": "django", "ecosystem": "PyPI", "version": "4.1.10"}, "advisory_ids": ["CVE-2023-36053"],
                       "expected_source": {"kind": "maintainer-security-release", "date": "2023-07-03"}, "reason": "4.1.10修复该编号；不是推荐当前使用此历史旧版。"}]}
    sca["references"] += [{"title": "Django官方2023-07-03公告", "url": "https://www.djangoproject.com/weblog/2023/jul/03/security-releases/"}]
    sast["references"] += [{"title": "OWASP固定源码与原标签", "url": "https://github.com/OWASP-Benchmark/BenchmarkPython/tree/" + COMMIT}]
    for filename, dataset in (("sast.json", sast), ("sca.json", sca)):
        print(json.dumps({"id": dataset["id"], "file": filename, "sha256": write(filename, dataset), "cases": len(dataset["cases"])}))


if __name__ == "__main__":
    main()
