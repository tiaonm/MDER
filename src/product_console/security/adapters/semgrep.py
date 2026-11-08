# 固定Semgrep CE输出的有界归一层；源码模式和数据流输出仍是需复核候选。
"""Semgrep CE 1.179.0 JSON mapping. Findings remain review candidates."""
from pathlib import PurePosixPath
from .. import contracts as c
from .. import rule_pack
from ..semgrep_tool import VERSION, IMAGE_ID, MANIFEST_DIGEST, CONFIG_DIGEST, IDENTITY_POLICY
from .osv import strict_json

DESCRIPTOR = c.EngineDescriptor("semgrep-ce","sast","源码安全检查",VERSION,
    "semgrep-adapter/v1",rule_pack.ID,"semgrep-json/v1.179.0")
EXTENSIONS={".py":"python",".pyi":"python",".js":"javascript",".jsx":"javascript",".mjs":"javascript",".cjs":"javascript"}


class SemgrepAdapter:
    descriptor=DESCRIPTOR
    pack_id, pack_sha256 = rule_pack.ID, rule_pack.SHA256

    def inspect(self, context):
        return self.prepare({}, context)

    # 只选择快照已纳入的支持后缀，超过文件上限整体拒绝；排除文件与不支持文件单独计数。
    def prepare(self, request, context):
        snapshot=context["snapshot"]
        inputs=[dict(row,language=EXTENSIONS[PurePosixPath(row["path"]).suffix.lower()])
                for row in snapshot["files"] if PurePosixPath(row["path"]).suffix.lower() in EXTENSIONS]
        if not inputs: c.fail("SEMGREP_NO_SOURCE","当前快照没有首批Python/JavaScript源文件。",409)
        if len(inputs)>3000: c.fail("SEMGREP_SOURCE_LIMIT","本profile最多3000份源码；未静默截断。",409)
        return {"schema":"semgrep-specification/v1","adapter_version":self.descriptor.adapter_version,
                "image_id":IMAGE_ID,"manifest_digest":MANIFEST_DIGEST,"rule_pack_sha256":self.pack_sha256,
                "config_digest":CONFIG_DIGEST,"identity_policy":IDENTITY_POLICY,
                "inputs":inputs,"excluded_count":len(snapshot["excluded"]),
                "unsupported_file_count":len(snapshot["files"])-len(inputs),
                "limits":{"timeout_seconds":300,"stdout_bytes":32*1024*1024,"stderr_bytes":4*1024*1024,
                          "memory_bytes":1536*1024*1024,"cpus":2,"pids":128},
                "gaps":["只处理快照实际纳入的Python/JavaScript文件，排除与其他文件不在本方法分母。",
                        "首包只有8个具名模型；不覆盖全部注入、业务权限或运行问题。",
                        "CE同函数数据流，跨函数/跨文件及未建模包装器仍是缺口。",
                        "配置声明和API模式只作候选，不是运行生效或可利用性证明。"]}

    # 固定版本的命令参数是方法契约，不沿被测仓库配置自动改变规则、忽略或遥测行为。
    @staticmethod
    def arguments():
        return ["scan","--oss-only","--config=/rules/rules.json","--json","--metrics=off",
                "--disable-version-check","--disable-nosem","--no-git-ignore","--no-rewrite-rule-ids",
                "--x-ignore-semgrepignore-files","--jobs=2","--timeout=10","--timeout-threshold=1",
                "--max-memory=512","--max-target-bytes=2097152","."]

    # 核实际输出版本、结果结构、已登记规则和输入路径，再重读候选所在源码的原字节。
    # 定位核行列类型及正下界、偏移范围与起止行／偏移顺序；scanned、未扫描、引擎错误及跳过规则分别保留，不把零候选当全覆盖。
    def parse(self, artifacts):
        if artifacts["exit_code"]!=0: raise ValueError("SEMGREP_EXIT_NOT_ZERO; retained stderr is authoritative")
        raw=artifacts["stdout"]
        if not raw: raise ValueError("SEMGREP_OUTPUT_EMPTY")
        value=strict_json(raw)
        if (type(value) is not dict or value.get("version")!=VERSION
                or type(value.get("results")) is not list or type(value.get("errors")) is not list
                or type(value.get("paths")) is not dict or type(value["paths"].get("scanned")) is not list):
            raise ValueError("SEMGREP_OUTPUT_SCHEMA_OR_VERSION")
        if value.get("engine_requested") not in (None,"OSS"): raise ValueError("SEMGREP_ENGINE_NOT_CE")
        if len(value["results"])>10000 or len(value["errors"])>5000: raise ValueError("SEMGREP_RESULT_COUNT_LIMIT")
        entries={row["path"]:row for row in artifacts["spec"]["inputs"]}
        models={row["id"]:row for row in artifacts["pack"]["rules"]}

        # 仅规范化已知工具路径前缀，最终必须落在本次输入清单，不按文件名模糊匹配。
        def path(raw_path):
            if type(raw_path) is not str: raise ValueError("SEMGREP_SOURCE_PATH_TYPE")
            relative=raw_path[5:] if raw_path.startswith("/src/") else raw_path[2:] if raw_path.startswith("./") else raw_path
            relative=c.relative_path(relative)
            if relative not in entries: raise ValueError("SEMGREP_SOURCE_OUTSIDE_INPUT")
            return relative

        scanned={path(p) for p in value["paths"]["scanned"]}
        if not scanned: raise ValueError("SEMGREP_NO_FILES_SCANNED")
        observations=[]
        for number,item in enumerate(value["results"]):
            if type(item) is not dict or item.get("check_id") not in models: raise ValueError("SEMGREP_RULE_NOT_IN_PACK")
            relative=path(item.get("path")); entry=entries[relative]; model=models[item["check_id"]]
            if relative not in scanned or entry["language"]!=model["language"]: raise ValueError("SEMGREP_FINDING_SCOPE")
            data=artifacts["reader"](entry)
            if len(data)!=entry["bytes"] or c.digest(data)!=entry["sha256"]:
                raise ValueError("SEMGREP_SOURCE_BYTES_CHANGED")
            for key in ("start","end"):
                point=item.get(key)
                if (type(point) is not dict or any(type(point.get(k)) is not int for k in ("line","col","offset"))
                        or not 0<=point["offset"]<=len(data) or point["line"]<1 or point["col"]<1):
                    raise ValueError("SEMGREP_LOCATION_INVALID")
            if item["start"]["offset"]>item["end"]["offset"] or item["start"]["line"]>item["end"]["line"]:
                raise ValueError("SEMGREP_LOCATION_ORDER")
            extra=item.get("extra")
            if type(extra) is not dict or type(extra.get("message")) is not str: raise ValueError("SEMGREP_FINDING_EXTRA")
            if extra.get("is_ignored") is True: raise ValueError("SEMGREP_SUPPRESSION_UNEXPECTED")
            lines=data.decode("utf-8",errors="replace").splitlines()
            if item["end"]["line"]>max(1,len(lines)): raise ValueError("SEMGREP_LINE_OUTSIDE_SOURCE")
            context_start=max(1,item["start"]["line"]-2)
            context="\n".join(lines[context_start-1:min(len(lines),item["end"]["line"]+2)])[:4000]
            identity={"rule":item["check_id"],"source_sha256":entry["sha256"],"path":relative,
                      "start":item["start"],"end":item["end"],"rule_pack_sha256":self.pack_sha256}
            observations.append({"id":"sg-"+c.digest(c.encoded(identity)),"fingerprint":c.digest(c.encoded(identity)),
                "rule_id":item["check_id"],"cwe":model["cwe"],"language":entry["language"],
                "severity_original":extra.get("severity"),"summary":extra["message"][:4000],
                "source":{k:entry[k] for k in ("path","bytes","sha256")},"start":item["start"],"end":item["end"],
                "context":{"start_line":context_start,"text":context,"truncated":len(context)>=4000},
                "classification":"candidate_only","review_required":True,
                "model":model["model"],"limitation":model["limitation"],
                "raw_ref":{"artifact":"stdout.json","sha256":c.digest(raw),"pointer":"/results/"+str(number)}})
        missing=sorted(set(entries)-scanned)
        gaps=list(artifacts["spec"]["gaps"])
        if missing: gaps.append(f"{len(missing)}份已选择源码不在引擎scanned集合；按完整清单保留，不能当已检查。")
        if value["errors"]: gaps.append(f"引擎报告{len(value['errors'])}项解析/运行事项，见原JSON errors；影响覆盖。")
        if value.get("skipped_rules"): gaps.append("引擎报告跳过规则；见原JSON skipped_rules。")
        partial=bool(missing or value["errors"] or value.get("skipped_rules"))
        return {"schema":"security-semgrep-result/v1","engine":"semgrep-ce","engine_version":VERSION,
                "adapter_version":self.descriptor.adapter_version,"rule_pack":self.pack_id,"rule_pack_sha256":self.pack_sha256,
                "analysis_state":"selected_sources_partial" if partial else "selected_sources_parsed",
                "selected_file_count":len(entries),"scanned_file_count":len(scanned),"unscanned_files":missing,
                "excluded_count":artifacts["spec"]["excluded_count"],"unsupported_file_count":artifacts["spec"]["unsupported_file_count"],
                "observation_count":len(observations),"observations":observations,"gaps":gaps,
                "tool_errors":value["errors"],"coverage":"首包8规则，仅实际scanned源码；不是全项目安全结论。",
                "conclusion":"源码模式/数据流候选，需结合上下文复核；零候选不等于项目安全。",
                "raw_stdout_sha256":c.digest(raw)}
