# 留存标签与原始归一化观察的独立计分复核；不运行引擎、不重标oracle，本轮也不执行此工具。
"""Independent check over retained labels and original engine-normalized rows.

Does not call the platform comparison/metric implementation, run any engine,
or relabel cases. It independently reconstructs each scoped observation bit.
"""
from collections import Counter
import csv
import hashlib
import json
from pathlib import Path
import sys

ROOT=Path(__file__).resolve().parents[1]


# 事实或指标不符时立即失败，不修正原成绩以求核对通过。
def require(value,code):
    if not value:raise AssertionError(code)


# 逐单元重建观测位与分层混淆矩阵，再独立算指标；输入有解析／未扫描缺口则拒绝本轮完整计分前提。
def main():
    folder=Path(sys.argv[1]).resolve()
    require(folder.is_relative_to(ROOT/"runtime/d28/acceptance"),"FOLDER_SCOPE")
    results=[]
    for filename,dataset_id in (("sast.json","sast-baseline-v1"),("sca.json","sca-django-cve-2023-36053")):
        dataset=json.loads((ROOT/"calibration/security-baseline-v1"/filename).read_bytes())
        report=json.loads((folder/"calibrations"/dataset_id/"evaluation.json").read_bytes())
        original=json.loads((folder/"calibrations"/dataset_id/"result.json").read_bytes())
        require(not original.get("tool_errors") and not original.get("unscanned_files"),"THIS_RUN_HAS_UNRESOLVED_PARSE_GAPS")
        count={group["id"]:Counter({"TP":0,"FP":0,"FN":0,"TN":0,"unassessable":0}) for group in dataset["strata"]}
        # strict同时守住单元数量，原报告case必须精确等于冻结标签，不按顺序悄悄截短。
        for case,actual in zip(dataset["cases"],report["cases"],strict=True):
            require(case==actual["case"],"ORACLE_CHANGED")
            # 上游CSV标签还须核原字节摘要、行号和测试ID，不能只相信派生expected字段。
            if case["expected_source"]["kind"]=="upstream-csv":
                reference=next(row for row in dataset["reference_files"] if row["path"].endswith('.csv'))
                raw=(ROOT/reference["path"]).read_bytes()
                require(hashlib.sha256(raw).hexdigest()==case["expected_source"]["file_sha256"],"CSV_DIGEST")
                line=list(csv.reader(raw.decode('utf-8').splitlines()))[case["expected_source"]["line"]-1]
                require(line[0]==case["expected_source"]["test_id"] and (line[2]=='true')==case["expected"]
                        and 'CWE-'+line[3]==case["cwe"],"UPSTREAM_LABEL_CHANGED")
            if dataset["engine"]=="semgrep-ce":
                hits=[row for row in original["observations"] if row["source"]["path"]==case["path"] and row["rule_id"] in case["rule_ids"]
                      and row["start"]["line"]<=case["end_line"] and row["end"]["line"]>=case["start_line"]]
            else:
                # 依赖侧先证明精确组件实际被提取，再判断具名公告是否被观察；缺提取不能按未命中计TN。
                require(any(row["source"]["path"]==case["path"] and row["name"].lower()==case["package"]["name"]
                            and row["version"]==case["package"]["version"] for row in original["packages"]),"DECLARED_COMPONENT_NOT_EXTRACTED")
                hits=[row for row in original["observations"] if row["source"]["path"]==case["path"] and row["package"]["version"]==case["package"]["version"]
                      and any(name in case["advisory_ids"] for name in [row["id"],*row["aliases"]])]
            label='TP' if hits and case["expected"] else 'FP' if hits else 'FN' if case["expected"] else 'TN'
            require(actual["classification"]==label and actual["detected"]==bool(hits),"OBSERVATION_CLASSIFICATION_CHANGED:"+case["id"])
            count[case["stratum"]][label]+=1
        for group in report["groups"]:
            counters=count[group["id"]];require(dict(counters)==group["counts"],"COUNT_CHANGED")
            tp,fp,fn,tn=(counters[key] for key in ('TP','FP','FN','TN'))
            # 分母为零保留None，不把无法定义的指标填零或满分。
            for field,top,bottom in [('precision',tp,tp+fp),('recall',tp,tp+fn),('accuracy',tp+tn,tp+fp+fn+tn),('f1',2*tp,2*tp+fp+fn)]:
                require(group[field]==(top/bottom if bottom else None),"METRIC_CHANGED:"+field)
        results.append({"dataset":dataset_id,"units":len(report["cases"]),"groups":report["groups"],"passed":True})
    value={"schema":"d28-independent-score-check/v1","passed":True,"platform_metric_functions_called":False,"items":results}
    # 核对产物独占新建，已有成绩与标签原件不回写。
    with (folder/"independent-score-check.json").open('x',encoding='utf-8') as stream:json.dump(value,stream,ensure_ascii=False,indent=2)
    print(json.dumps({"passed":True,"units":sum(row["units"] for row in results)}));return 0


if __name__=='__main__':raise SystemExit(main())
