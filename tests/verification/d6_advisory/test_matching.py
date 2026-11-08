# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
# 本轮只注释未运行：离线匹配工程用例不算新增公告查询、目标测试或安全覆盖。
"""Offline component checks for the new D6 matcher; no target or source calls."""
from __future__ import annotations
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[3]
MODULE = ROOT / "tools/d6_advisory/src/d6_advisory/matching.py"
spec = importlib.util.spec_from_file_location("d6_matching_component", MODULE)
matching = importlib.util.module_from_spec(spec)
spec.loader.exec_module(matching)


# 构造明确合成的公告，便于隔离区间／枚举边界；TEST-LOCAL-1不冒充上游真实公告。
def advisory(events=None, *, versions=None, name="example-package", ecosystem="PyPI"):
    item = {"package": {"name": name, "ecosystem": ecosystem}}
    if events is not None:
        item["ranges"] = [{"type": "ECOSYSTEM", "events": events}]
    if versions is not None:
        item["versions"] = versions
    return {"id": "TEST-LOCAL-1", "affected": [item]}


# 分别断言match、excluded、undetermined及withdrawn；不能把解析不了当作未命中。
class MatchingChecks(unittest.TestCase):
    # 统一调用判定器并核状态，结果作为后续证据字段断言输入，不修改判据。
    def check(self, version, item, expected, name="example-package"):
        result = matching.evaluate_advisory(name, version, item)
        self.assertEqual(result["status"], expected, result)
        return result

    # 修复边界本身不在受影响区间，旧版正例还须带原affected索引。
    def test_affected_old_release_and_exclusive_fixed_boundary(self):
        item = advisory([{"introduced": "4.2"}, {"fixed": "4.2.3"}])
        result = self.check("4.2.2", item, "match")
        self.check("4.2.3", item, "excluded")
        self.assertEqual(result["affected_evidence"][0]["affected_index"], 0)

    # 查询返回候选不等于精确版本真的处于公告范围。
    def test_query_candidate_with_wrong_version_is_not_a_hit(self):
        self.check("5.0", advisory([{"introduced": "4.2"}, {"fixed": "4.2.3"}]), "excluded")

    # 已撤回公告不得继续作为命中依据。
    def test_withdrawn_advisory_cannot_match(self):
        item = advisory(versions=["1.0"])
        item["withdrawn"] = "2025-01-01T00:00:00Z"
        self.check("1.0", item, "withdrawn")

    # 撤回时间非法不能当未撤回，保持无法判断。
    def test_invalid_withdrawn_fact_stays_unknown(self):
        item = advisory(versions=["1.0"])
        item["withdrawn"] = ""
        self.check("1.0", item, "undetermined")

    # epoch／local／预发布等不支持格式不可偷偷归一成稳定版。
    def test_unsupported_component_versions_are_not_silently_normalized(self):
        for version in ["1!1.0", "1.0+local", "1.0rc1", "1.0.dev1", "1.0.post1", "v1.0", "*", 1]:
            with self.subTest(version=version):
                self.check(version, advisory(versions=["1.0"]), "undetermined")

    # 多位数版本段必须数字比较。
    def test_public_numeric_release_comparison_is_not_lexicographic(self):
        self.check("1.10", advisory([{"introduced": "1.9"}, {"fixed": "1.11"}]), "match")

    # 稳定数字版尾零等价，修复边界的相等仍应排除。
    def test_trailing_release_zeros_have_pep440_equality(self):
        self.check("1.0.0", advisory(versions=["1.0"]), "match")
        self.check("1.0.0", advisory([{"introduced": "0"}, {"fixed": "1"}]), "excluded")

    # 0起始与无上界事件两种边界分别检验。
    def test_introduced_zero_is_unbounded_and_open_range_stays_open(self):
        self.check("0.0.1", advisory([{"introduced": "0"}, {"fixed": "1.0"}]), "match")
        self.check("99.0", advisory([{"introduced": "2.0"}]), "match")

    # last_affected包含最后受影响版本，不可套fixed的排除语义。
    def test_last_affected_is_inclusive(self):
        item = advisory([{"introduced": "1"}, {"last_affected": "2"}])
        self.check("2.0", item, "match")
        self.check("2.0.1", item, "excluded")

    # limit端点按排除处理，与last_affected不同。
    def test_limit_is_exclusive(self):
        item = advisory([{"introduced": "0"}, {"limit": "2"}])
        self.check("1.9", item, "match")
        self.check("2", item, "excluded")

    # 再次引入前的中间空隙不能被合成一个连续受影响区间。
    def test_reintroduced_ranges_keep_the_gap(self):
        item = advisory([{"introduced": "1"}, {"fixed": "2"}, {"introduced": "3"}, {"fixed": "4"}])
        self.check("1.5", item, "match")
        self.check("2.5", item, "excluded")
        self.check("3.5", item, "match")

    # 多个独立分支按并集求值，不填分支之间的非受影响版本。
    def test_different_release_branches_are_not_joined(self):
        item = advisory([{"introduced": "3.2"}, {"fixed": "3.2.20"}])
        item["affected"][0]["ranges"].append({"type": "ECOSYSTEM", "events": [{"introduced": "4.2"}, {"fixed": "4.2.3"}]})
        self.check("4.1", item, "excluded")
        self.check("4.2.2", item, "match")

    # 枚举没有当前版本不能抵消未知端点，仍无法判定。
    def test_missing_enumeration_member_does_not_override_unknown_range(self):
        item = advisory([{"introduced": "1.0a1"}, {"fixed": "2"}], versions=["1.5"])
        self.check("1.7", item, "undetermined")

    # 已知枚举命中也不能掩盖同公告不支持的范围。
    def test_known_member_does_not_hide_an_unsupported_same_advisory_range(self):
        self.check("1.5", advisory([{"introduced": "1.0a1"}, {"fixed": "2"}], versions=["1.5"]), "undetermined")

    # GIT范围不能借数字形状事件当ECOSYSTEM解析。
    def test_unrecognized_range_type_is_unknown(self):
        item = advisory([{"introduced": "0"}])
        item["affected"][0]["ranges"][0]["type"] = "GIT"
        self.check("1.0", item, "undetermined")

    # 先结束、倒序、重复开始及多键事件都不能得确定排除。
    def test_conflicting_or_malformed_events_are_unknown(self):
        for events in [[{"fixed": "2"}], [{"introduced": "2"}, {"fixed": "1"}],
                       [{"introduced": "1"}, {"introduced": "2"}],
                       [{"introduced": "1", "fixed": "2"}]]:
            with self.subTest(events=events):
                self.check("2.5", advisory(events), "undetermined")

    # 已独立闭合分支的排列顺序不改变并集；分析不能修改原events排序。
    def test_closed_branches_in_reverse_order_keep_their_union_and_gap(self):
        item = advisory([{"introduced": "4.2"}, {"fixed": "4.2.3"},
                         {"introduced": "4.0"}, {"fixed": "4.1.10"},
                         {"introduced": "3.2"}, {"fixed": "3.2.20"}])
        original_events = copy.deepcopy(item["affected"][0]["ranges"][0]["events"])
        self.check("4.2.2", item, "match")
        self.check("4.1.10", item, "excluded")
        self.check("3.2.19", item, "match")
        self.assertEqual(item["affected"][0]["ranges"][0]["events"], original_events)

    # 明确预发布枚举与稳定输入不相等，证据应保留原列表索引与排除原因。
    def test_supported_prerelease_enumeration_never_equals_stable_query(self):
        item = advisory([{"introduced": "4.2"}, {"fixed": "4.2.3"}],
                        versions=["4.1a1", "4.2.2"])
        result = self.check("4.2.2", item, "match")
        self.assertEqual(result["affected_evidence"][0]["nonmatching_prerelease_versions"], [
            {"version_index": 0, "value": "4.1a1", "reason": "ENUMERATED_PRERELEASE_DIFFERS_FROM_STABLE_INPUT",
             "definitely_nonmatching": True}])
        self.assertEqual(result["affected_evidence"][0]["uninterpreted_versions"], [])
        self.check("4.2.3", item, "excluded")

    # 仅具名小写ASCII形状可作身份排除，其余拼写／后缀不能借宽松兼容越界。
    def test_only_exact_lowercase_ascii_prerelease_metadata_gets_identity_exclusion(self):
        for version in ["4.1a1", "4.1b1", "4.1rc1", "0a1", "0.0rc0"]:
            with self.subTest(metadata_version=version):
                result = self.check("4.2.3", advisory(versions=[version]), "excluded")
                self.assertTrue(result["affected_evidence"][0]["nonmatching_prerelease_versions"][0]["definitely_nonmatching"])
        for version in ["4.1A1", "4.1RC1", "4.1pre1", "4.1a", "4.1a1\n", "v4.1rc1", "4.1.dev1", "4.1.post1",
                        "1!4.1rc1", "4.1rc1+local", "4.1rc1 vendor", "4.1arbitrary1"]:
            with self.subTest(uninterpreted_version=version):
                self.check("4.2.3", advisory(versions=[version]), "undetermined")

    # 已知命中可保留，但没有已知命中时未知枚举必须阻止未命中结论。
    def test_arbitrary_unknown_metadata_still_prevents_unproven_exclusion(self):
        item = advisory([{"introduced": "4.2"}, {"fixed": "4.2.3"}],
                        versions=["uninterpreted-vendor", "4.2.2"])
        self.check("4.2.2", item, "match")
        result = self.check("4.2.3", item, "undetermined")
        self.assertEqual(result["affected_evidence"][0]["uninterpreted_versions"][0]["value"], "uninterpreted-vendor")

    # 另一affected记录的未知枚举不擦掉已经证明的命中，其未知位置仍保留。
    def test_unknown_enumeration_in_another_record_does_not_erase_proven_hit(self):
        item = advisory(versions=["4.2.2"])
        item["affected"].append(advisory(versions=["uninterpreted-vendor"])["affected"][0])
        result = self.check("4.2.2", item, "match")
        self.assertEqual(result["affected_evidence"][1]["status"], "undetermined")
        self.assertEqual(result["affected_evidence"][1]["uninterpreted_versions"][0]["version_index"], 0)

    # 未知区间与未知枚举是不同限制，前者仍阻止整条公告确定命中。
    def test_unknown_range_in_another_record_still_prevents_candidate_match(self):
        item = advisory(versions=["4.2.2"])
        item["affected"].append(advisory([{"introduced": "4.2a1"}, {"fixed": "4.2.3"}])["affected"][0])
        self.check("4.2.2", item, "undetermined")

    # 只读固定历史查询／详情原件并核摘要，当前执行本用例也不会重新联网或更新公告事实。
    def test_original_live_query_and_detail_formats_are_hash_bound_regressions(self):
        base = ROOT / "runtime/d6/positive/2026-10-24T150951.765315_0000-d8e1dad5/queries"
        records = [
            ("expected-advisory-detail/response.raw", "9ca2575fdd580131f1c473bf7890f16b8b58bf6603bb261de98f828522799fe4"),
            ("query-page-01/response.raw", "11626fec30db4a2d8f7419a3afd7ea67bde4e41c92abba9e38f2b92cc55da48d")]
        for relative, digest in records:
            with self.subTest(original=relative):
                raw = (base / relative).read_bytes()
                self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
                value = json.loads(raw)
                item = value if "affected" in value else next(
                    row for row in value["vulns"] if row["id"] == "PYSEC-2023-100")
                original = copy.deepcopy(item)
                result = self.check("4.2.2", item, "match", "Django")
                evidence = result["affected_evidence"][0]
                self.assertEqual(evidence["range_evaluations"][0]["matching_intervals"], [0])
                self.assertEqual(evidence["versions"][46], "4.2.2")
                self.assertEqual([x["value"] for x in evidence["nonmatching_prerelease_versions"]],
                                 ["4.1a1", "4.1b1", "4.1rc1"])
                self.assertEqual(evidence["uninterpreted_versions"], [])
                boundary = self.check("4.2.3", item, "excluded", "Django")
                self.assertEqual(boundary["affected_evidence"][0]["range_evaluations"][0]["matching_intervals"], [])
                self.assertEqual(item, original)

    # 合法名称归一仅在相同PyPI包内使用，npm或不同包不能借同版本命中。
    def test_name_normalization_is_bounded_to_matching_pypi_package(self):
        item = advisory(versions=["1.0"], name="Example_Package")
        self.check("1.0", item, "match", "example.package")
        self.check("1.0", item, "excluded", "different-package")
        self.check("1.0", advisory(versions=["1.0"], ecosystem="npm"), "excluded")

    # 缺包身份或成员关系应无法判定，不补成排除。
    def test_missing_identity_or_membership_never_becomes_excluded(self):
        item = advisory(versions=["1.0"])
        del item["affected"][0]["package"]["name"]
        self.check("1.0", item, "undetermined")
        self.check("1.0", advisory(), "undetermined")
        self.check("1.0", {"affected": []}, "undetermined")

    # 修改返回证据副本也不能污染原公告。
    def test_matching_does_not_mutate_original_advisory(self):
        item = advisory([{"introduced": "0"}, {"fixed": "2"}], versions=["1.0"])
        old = copy.deepcopy(item)
        result = self.check("1.0", item, "match")
        result["affected_evidence"][0]["package"]["name"] = "changed-copy"
        self.assertEqual(item, old)


if __name__ == "__main__":
    unittest.main(verbosity=2)
