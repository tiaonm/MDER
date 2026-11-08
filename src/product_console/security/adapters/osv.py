# 依赖清单与OSV工具输出的适配层；原清单、兼容副本、返回组件与公告候选各留身份。
"""OSV 2.7.0 lockfile-only adapter; no subprocess or package installation."""
import json
import re
from pathlib import Path, PurePosixPath

from ..contracts import EngineDescriptor, digest, encoded, fail
from .. import osv_tool

DESCRIPTOR = EngineDescriptor("osv-scanner", "sca", "依赖安全检查", "2.7.0",
                              "osv-adapter/v2", None, "osv-json/v2.7.0")
COMPATIBILITY_POLICY = "npm-resolved-false/v1"


# JSON拒绝重复键及NaN／Infinity命名常量；这里不声称核验所有数值的有限性。
def strict_json(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError("DUPLICATE_JSON_KEY")
            result[key] = value
        return result
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=pairs,
                      parse_constant=lambda _: (_ for _ in ()).throw(ValueError("NONFINITE_JSON")))


# 先核原清单摘要；仅对已知package-lock结构省略resolved:false元数据，原字节与修改位置另留。
# 兼容处理不补注册源、组件版本或依赖边，结构／遍历预算不足就拒绝，而不是放宽提取规则。
def prepare_engine_input(entry, raw):
    """Preserve source bytes; derive only a narrowly recorded parser input.

    The pinned SCALIBR decoder uses a Go string for resolved. Historical
    lockfiles can contain false there. Omit ONLY that false metadata value;
    never synthesize a registry URL, identity, version or dependency edge.
    """
    if len(raw) != entry["bytes"] or digest(raw) != entry["sha256"]:
        raise ValueError("OSV_INPUT_IDENTITY_CHANGED")
    if PurePosixPath(entry["path"]).name != "package-lock.json":
        return raw, []
    value = strict_json(raw)
    if type(value) is not dict or type(value.get("lockfileVersion")) is not int or value["lockfileVersion"] not in {1, 2, 3}:
        raise ValueError("OSV_LOCKFILE_VERSION")
    changes, visited = [], 0

    def normalize(item, tokens):
        nonlocal visited
        visited += 1
        if visited > 20000 or len(tokens) > 128:
            raise ValueError("OSV_LOCKFILE_STRUCTURE_LIMIT")
        if type(item) is not dict:
            raise ValueError("OSV_LOCKFILE_DEPENDENCY_OBJECT")
        if item.get("resolved") is False:
            pointer = "/" + "/".join(token.replace("~", "~0").replace("/", "~1") for token in (*tokens, "resolved"))
            if len(pointer) > 4096 or len(changes) >= 5000:
                raise ValueError("OSV_LOCKFILE_COMPATIBILITY_LIMIT")
            changes.append({"pointer": pointer, "operation": "remove", "original_value": False})
            del item["resolved"]
        elif "resolved" in item and item["resolved"] is not None and type(item["resolved"]) is not str:
            raise ValueError("OSV_LOCKFILE_RESOLVED_TYPE")

    # Legacy dependency objects recurse through dependencies. The packages
    # table in v2/v3 instead has string-valued dependency declarations, which
    # must NOT be treated as recursively installed package objects.
    pending = []
    if "dependencies" in value:
        pending.append((value["dependencies"], ("dependencies",)))
    while pending:
        table, tokens = pending.pop()
        if type(table) is not dict:
            raise ValueError("OSV_LOCKFILE_DEPENDENCIES_TYPE")
        for name, item in table.items():
            position = (*tokens, name)
            normalize(item, position)
            if "dependencies" in item:
                pending.append((item["dependencies"], (*position, "dependencies")))
    if "packages" in value:
        if type(value["packages"]) is not dict:
            raise ValueError("OSV_LOCKFILE_PACKAGES_TYPE")
        for name, item in value["packages"].items():
            normalize(item, ("packages", name))
    return (encoded(value) if changes else raw), changes


def compatibility_gap(path, count):
    return (path + "：本次引擎副本将" + str(count) + "处resolved:false视为下载位置未知，省略该元数据；"
            "原件、组件名/版本、integrity及依赖关系不变。不推定来源为公共仓库，来源归属与完整提取仍有缺口。")


class OSVExecutionError(ValueError):
    """A bounded local diagnostic, distinct from a secondary JSON exception."""


# 保留主执行失败原因及有界可读诊断，不让空JSON的次级错误覆盖原stderr责任。
def output_failure(message, artifacts):
    text = artifacts.get("stderr", b"").decode("utf-8", errors="replace")
    text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)
    text = "".join(char for char in text if char in "\r\n\t" or (ord(char) >= 32 and ord(char) != 127))
    lines = [line.strip() for line in text.splitlines() if line.strip()]
    important = [line for line in lines if "could not extract:" in line or "Error during extraction:" in line]
    reason = important[-1] if important else "；".join(lines[-3:])
    if "could not extract:" in reason:
        reason = reason.split("could not extract:", 1)[1].strip()
    return OSVExecutionError(message + (" 原因：" + reason[:1200] if reason else " 原始运行日志没有可用说明。")
                             + " 完整原件见stderr.log；未生成依赖检查结论。")


# 依赖输入准入只接受当前规定的requirements和lock形态；无版本声明记缺口，不安装或猜版本。
# 缺口展示有界但总数另记；不支持内容不会因日志截断获得覆盖。
def select_inputs(snapshot, reader):
    selected, gaps = [], []
    gap_count = 0
    def gap(message):
        nonlocal gap_count
        gap_count += 1
        if len(gaps) < 100:
            gaps.append(message)
    for entry in snapshot["files"]:
        name = PurePosixPath(entry["path"]).name
        if name not in {"requirements.txt", "package-lock.json"}:
            continue
        if "," in entry["path"]:
            gap(entry["path"] + "：首批不接受含逗号的依赖路径，避免CLI列表参数拆分；本文件未执行。")
            continue
        if len(selected) >= 20:
            fail("OSV_INPUT_LIMIT", "本次最多20份依赖输入，未静默截断。")
        raw = reader(entry)
        if name == "requirements.txt":
            lines = raw.decode("utf-8-sig").splitlines()
            if len(lines) > 5000:
                fail("OSV_REQUIREMENT_LINES", "每份requirements首批最多5000行，未截断执行。")
            meaningful = [line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")]
            # An admission restriction, not a replacement dependency parser:
            # let OSV perform extraction, but never guess ranges or follow URLs.
            pin = r"[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?\s*==\s*[A-Za-z0-9_.+!-]+\s*(?:#.*)?"
            bare = r"[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?\s*(?:#.*)?"
            if not meaningful or not any(re.fullmatch(pin, line) for line in meaningful) or any(not re.fullmatch(pin, line) and not re.fullmatch(bare, line) for line in meaningful):
                gap(entry["path"] + "：首批仅处理精确==声明及无版本声明；含范围、包含文件、URL、标记或选项，整份未执行。")
                continue
            for index, line in enumerate(lines, 1):
                if line.strip() and not line.lstrip().startswith("#") and re.fullmatch(bare, line.strip()):
                    gap(entry["path"] + ":" + str(index) + "：无固定版本，保留缺口；没有安装或猜测版本。")
        else:
            value = strict_json(raw)
            if type(value) is not dict or type(value.get("lockfileVersion")) is not int or value["lockfileVersion"] not in {1, 2, 3}:
                gap(entry["path"] + "：不是首批package-lock v1/v2/v3，未猜测解析。")
                continue
            try:
                _, changes = prepare_engine_input(entry, raw)
            except ValueError as exc:
                gap(entry["path"] + "：依赖结构不满足固定引擎输入要求（" + str(exc)[:100] + "），本文件未执行。")
                continue
            if changes:
                gap(compatibility_gap(entry["path"], len(changes)))
        selected.append(dict(entry))
    if not selected:
        fail("OSV_INPUT_MISSING", "没有可准入的依赖输入。" + "；".join(gaps[:3]), 409)
    if gap_count > len(gaps):
        gaps.append("输入缺口共" + str(gap_count) + "项，仅展示前100项，剩余声明没有因此获得覆盖。")
    return selected, gaps


class OSVAdapter:
    descriptor = DESCRIPTOR

    def inspect(self, context):
        return osv_tool.inspect(context["root"])

    # 固定输入、副本兼容策略、工具身份和运行预算；在线公告查询不证明实际部署或可利用性。
    def prepare(self, request, context):
        entries, gaps = select_inputs(context["snapshot"], context["reader"])
        return {"schema": "osv-specification/v2", "inputs": entries, "gaps": gaps,
                "adapter_version": DESCRIPTOR.adapter_version, "compatibility_policy": COMPATIBILITY_POLICY,
                "tool": {"version": osv_tool.VERSION, "sha256": osv_tool.SHA256},
                "network": "OSV在线公告查询；不证明实际安装或可利用性",
                "limits": {"timeout_seconds": 300, "stdout_bytes": 32 * 1024 * 1024,
                           "stderr_bytes": 4 * 1024 * 1024, "job_memory_bytes": 768 * 1024 * 1024}}

    # 只用显式锁文件和平台配置，禁用额外依赖解析及Go／Rust调用分析；锁文件提取仍由OSV执行。
    def arguments(self, work, entries, *, engine_paths=None):
        return ["scan", "source", "--format=json", "--all-packages", "--no-resolve", "--no-ignore",
                "--no-call-analysis=go", "--no-call-analysis=rust", "--config=" + str(work / "platform.toml"),
                *["--lockfile=:" + str(engine_paths[entry["path"]] if engine_paths is not None else work / entry["path"])
                  for entry in entries]]

    # 先区分执行失败和公告命中退出码，再核返回来源对应本次确切输入；缺版本组件保留未解析计数。
    # 每个候选绑定组件、原清单摘要和公告ID；返回范围、撤回及时间字段如实保留，不自行补影响证明。
    # 所有所选输入须有返回组件且退出码与候选一致；实际提取分母不冒称独立盘点的完整依赖图。
    def parse(self, artifacts):
        code = artifacts["exit_code"]
        # Extraction/launch failures are primary; never mask them by trying to
        # decode empty stdout first. Exit 1 can still mean advisory matches.
        if type(code) is not int or code not in (0, 1):
            raise output_failure("OSV执行失败（退出码" + str(code) + "）。", artifacts)
        if not artifacts["stdout"].strip():
            raise output_failure("OSV没有生成JSON输出（退出码" + str(code) + "）。", artifacts)
        try:
            value = strict_json(artifacts["stdout"])
        except (ValueError, UnicodeError) as exc:
            raise output_failure("OSV输出不是有效的结果JSON（退出码" + str(code) + "）。", artifacts) from exc
        if type(value) is not dict or type(value.get("results")) is not list:
            raise ValueError("OSV_RESULTS_SCHEMA")
        engine_paths = artifacts.get("engine_paths")
        expected = {str((engine_paths[e["path"]] if engine_paths is not None else artifacts["work"] / e["path"]).resolve()).casefold(): e
                    for e in artifacts["inputs"]}
        packages, observations, seen_sources, unresolved = [], [], set(), 0
        for source in value["results"]:
            if type(source) is not dict or type(source.get("source")) is not dict or type(source.get("packages")) is not list:
                raise ValueError("OSV_SOURCE_SCHEMA")
            info = source["source"]
            if info.get("type") != "lockfile" or type(info.get("path")) is not str:
                raise ValueError("OSV_SOURCE_TYPE")
            actual = Path(info["path"])
            actual = actual if actual.is_absolute() else artifacts["work"] / actual
            key = str(actual.resolve()).casefold()
            if key not in expected:
                raise ValueError("OSV_SOURCE_BINDING")
            entry = expected[key]
            if source["packages"]:
                seen_sources.add(key)
            for row in source["packages"]:
                p = row.get("package") if type(row) is dict else None
                if type(p) is not dict or any(type(p.get(k)) is not str or len(p[k]) > 1024 for k in ("name", "version", "ecosystem")) or not p["name"]:
                    raise ValueError("OSV_PACKAGE_SCHEMA")
                if not p["version"]:
                    unresolved += 1
                    continue
                if p["ecosystem"] not in {"PyPI", "npm"}:
                    raise ValueError("OSV_ECOSYSTEM")
                component = {k: p[k] for k in ("name", "version", "ecosystem")}
                ref = {"path": entry["path"], "sha256": entry["sha256"]}
                packages.append({**component, "source": ref})
                vulns = row.get("vulnerabilities", [])
                if type(vulns) is not list:
                    raise ValueError("OSV_ADVISORIES_SCHEMA")
                for advisory in vulns:
                    if type(advisory) is not dict or type(advisory.get("id")) is not str or not 1 <= len(advisory["id"]) <= 240:
                        raise ValueError("OSV_ADVISORY_ID")
                    identity = {"engine": "osv-scanner", "source": ref, "package": component, "id": advisory["id"]}
                    observations.append({**identity, "fingerprint": digest(encoded(identity)),
                        "aliases": advisory.get("aliases", []), "summary": str(advisory.get("summary", ""))[:4000],
                        "modified": advisory.get("modified"), "withdrawn": advisory.get("withdrawn"),
                        "affected": advisory.get("affected", []), "severity": advisory.get("severity", []),
                        "classification": "公告匹配候选，未确认实际安装或可利用性"})
                    if len(observations) > 30000:
                        raise ValueError("OSV_OBSERVATION_LIMIT")
                if len(packages) > 10000:
                    raise ValueError("OSV_PACKAGE_LIMIT")
        if not packages or seen_sources != set(expected):
            raise ValueError("OSV_INPUT_COVERAGE_INCOMPLETE")
        if code not in (0, 1) or (code == 0 and observations) or (code == 1 and not observations):
            raise ValueError("OSV_EXIT_RESULT_INCONSISTENT")
        return {"schema": "security-osv-observation/v1", "analysis_state": "selected_inputs_partial" if artifacts.get("gaps") or unresolved else "selected_inputs_parsed",
                "packages": packages, "package_count": len(packages), "observations": observations,
                "observation_count": len(observations), "unresolved_output_packages": unresolved, "coverage": "仅本次选定锁文件/精确声明",
                "conclusion": "发现公告匹配候选" if observations else "本次解析组件未匹配到公告，不等于项目安全",
                "gaps": artifacts.get("gaps", []) + ["没有安装依赖、确认部署组件或分析调用可达性。",
                    "组件分母来自OSV实际返回；没有独立证明每条声明或完整依赖图均已提取。",
                    "未提供完整HTTP查询流水；原JSON保存返回的公告正文，公告库不是离线冻结版本。",
                    "清单之外及导入时排除的文件未检查；范围版本与其他依赖格式未覆盖。"]}
