"""D155固定JS方法的首次分析与后续试用，共享有界快照读者。

首次分析的权威来自用户显式选择的固定包，不伪造旧Python经验或AI任务。
它只产生条件性源码结果；经验审核、规则草稿和发布仍走各自原入口。
"""
import time
from copy import deepcopy
import psutil

from .. import contracts as c
from ..projects import SecurityProjects
from . import recipe_registry as recipes


def _point(point, sources):
    """只接精确原字节位置；未知位置可作为缺口，不能伪造已定位证据。"""
    if type(point) is not dict or point.get('path') not in sources:
        c.fail('RULE_JS_EVIDENCE', 'JS证据没有指向本次实际提供的源码。', 409)
    raw = sources[point['path']]
    lo, hi = point.get('start_byte'), point.get('end_byte')
    start, end = point.get('start_line'), point.get('end_line')
    if (point.get('source_sha256') != c.digest(raw)
            or any(type(x) is not int for x in (lo, hi, start, end))
            or not 0 <= lo < hi <= len(raw)
            or start != raw[:lo].count(b'\n') + 1
            or end != raw[:hi - 1].count(b'\n') + 1):
        c.fail('RULE_JS_EVIDENCE', 'JS证据SHA、行或字节跨度与原件不一致。', 409)


def checked_analysis(result, sources, value):
    """工件必须覆盖全部实际源码，空跑、重复输出或错来源不能变成通过。

    方法缺口允许无精确跨度，但必须保留文件/SHA和原因；风险候选则必须
    有准确主定位及有界的真实证据链。此函数不重新解释E算法的风险语义。
    """
    if (type(result) is not dict or type(result.get('files')) is not list
            or result.get('source_execution') is not False
            or result.get('security_confirmation') is not False):
        c.fail('RULE_JS_ANALYSIS', 'JS分析工件结构或只读属性不符。', 409)
    expected = {p for p in sources if recipes.intake_kind(p, value) == 'source'}
    actual = [x.get('path') for x in result['files'] if type(x) is dict]
    if len(actual) != len(result['files']) or len(set(actual)) != len(actual) or set(actual) != expected:
        c.fail('RULE_JS_ANALYSIS_COVERAGE', 'JS分析与本次实际输入集合不闭合。', 409)
    for row in result['files']:
        if (row.get('source_sha256') != c.digest(sources[row['path']])
                or type(row.get('candidates')) is not list or type(row.get('gaps')) is not list):
            c.fail('RULE_JS_ANALYSIS', 'JS文件工件摘要或观察集合不符。', 409)
        for candidate in row['candidates']:
            _point(candidate, sources)
            evidence = candidate.get('evidence')
            if (candidate.get('review_required') is not True
                    or type(evidence) is not list or not 1 <= len(evidence) <= 128):
                c.fail('RULE_JS_EVIDENCE', 'JS候选必须保留待复核标志与有界证据链。', 409)
            for point in evidence:
                _point(point, sources)
        for gap in row['gaps']:
            if (type(gap) is not dict or gap.get('path') != row['path']
                    or gap.get('source_sha256') != row['source_sha256'] or not gap.get('reason')):
                c.fail('RULE_JS_GAP', 'JS缺口必须保留真实文件、摘要和原因。', 409)
            coordinates = [gap.get(k) for k in ('start_line', 'end_line', 'start_byte', 'end_byte')]
            file_anchor = (gap.get('location_precision') == 'file_anchor_without_AST'
                and gap.get('role') == 'diagnostic_anchor' and coordinates == [1, 1, 0, 0]
                and all(type(x) is int for x in coordinates))
            if any(x is not None for x in coordinates) and not file_anchor:
                _point(gap, sources)
    return result


def prepare_analysis(original, sources, value):
    """严格E生产者入口：验证公共hi边界，再生成平台覆盖行；旧平面校验不放宽。

    原始工件与派生工件分列，只有此入口供首次分析、内部评价和试用共同消费。
    不能递归改摘要回执中的Origin，也不能把派生覆盖行反写到公共SourceSpan。
    """
    from .js_evidence_projection import project_analysis
    if not recipes.is_js_flow(value):
        c.fail('RULE_JS_ANALYSIS', '此原位投影只接受准确登记的JS方法。', 409)
    try:
        result = project_analysis(original, sources, recipes.full_id(value))
    except (ValueError, UnicodeError) as error:
        c.fail('RULE_JS_EVIDENCE', 'JS原始边界证据校验失败：' + str(error), 409)
    result = checked_analysis(result, sources, value)
    result['engine_original_output'] = deepcopy(original)
    result['engine_original_output_sha256'] = c.digest(c.encoded(original))
    result['coordinate_representation'] = 'M_covered_lines_with_original_E_half_open_boundaries/1'
    return result


def scored_source_identity(entry_raw, scored_path, scored_raw, result):
    """入口材料和实际评分文件分别绑定，辅助文件命中不能借入口SHA冒充原件。"""
    c.relative_path(scored_path)
    if (type(entry_raw) is not bytes or type(scored_raw) is not bytes
            or result.get('path') != scored_path or result.get('source_sha256') != c.digest(scored_raw)):
        c.fail('RULE_CORPUS_SCORE_SOURCE', 'JS评分文件与实际原字节身份不符。', 409)
    return {'source_sha256': c.digest(scored_raw), 'main_source_sha256': c.digest(entry_raw),
        'scored_source_sha256': c.digest(scored_raw), 'scored_path': scored_path}


def retained_evidence(output):
    """原样保存E已提供的解析收尾/摘要回执；不把摘要引用说成完整AST原件。

    原引用可从持久运行回读对应边界回执，文件SHA映射是明确的M派生投影。
    超出元数据额度明确失败，不静默截断成看似闭合的证据链。
    """
    receipts, bindings = [], []
    for row in output['files']:
        items = row.get('e_summary_evidence', [])
        if type(items) is not list or any(type(item) is not dict for item in items):
            c.fail('RULE_JS_RECEIPT', 'E摘要边界回执必须是原始对象列表。', 409)
        receipts.extend(items)
        if items:
            bindings.append({'path': row['path'], 'source_sha256': row['source_sha256'],
                'summary_refs': [item.get('summary_ref') for item in items],
                'role': 'M_file_binding_projection_of_E_receipts'})
    values = {'e_summary_evidence': receipts, 'e_summary_file_bindings': bindings,
        'parser_receipts': output.get('parser_receipts', []),
        'parser_output_refs': output.get('parser_output_refs', []),
        'context_evidence': output.get('context_evidence', []),
        'parser_original_stdout_stored': False}
    if 'engine_original_output' in output:
        original = output['engine_original_output']
        if output.get('engine_original_output_sha256') != c.digest(c.encoded(original)):
            c.fail('RULE_JS_RECEIPT', 'JS原始工件与投影引用摘要不符。', 409)
        values.update(engine_original_output=deepcopy(original),
            engine_original_output_sha256=output['engine_original_output_sha256'],
            coordinate_representation=output['coordinate_representation'])
    for name in ('parser_receipts', 'parser_output_refs', 'context_evidence'):
        if type(values[name]) is not list or any(type(x) is not dict for x in values[name]):
            c.fail('RULE_JS_RECEIPT', '解析器与上下文回执结构不符。', 409)
    if len(c.encoded(values)) > 2 * 1024 ** 2:
        c.fail('RULE_JS_RECEIPT_LIMIT', 'JS方法回执超过2MiB，未截断冒充完整原件。', 409)
    return values


class PackagedAnalysis:
    """只通过Lifecycle追加原件，不自建表、不执行目标、不发布通道。"""
    def __init__(self, lifecycle):
        self.service, self.root, self.store = lifecycle, lifecycle.root, lifecycle.store

    def initial(self, payload, key):
        """显式首次分析，准确配方与确认缺一拒绝；GET永远不会进入此方法。"""
        c.fields(payload, {'snapshot_id', 'recipe_id', 'expected_recipe_sha256', 'confirm_static_analysis'})
        if not recipes.is_js_flow(payload['recipe_id']) or payload['confirm_static_analysis'] is not True:
            c.fail('RULE_PACKAGED_CONFIRM', '仅允许显式确认固定JS方法的首次只读分析。', 409)
        value = recipes.recipe(payload['recipe_id'])
        if payload['expected_recipe_sha256'] != c.digest(c.encoded(value)):
            c.fail('RULE_RECIPE_CHANGED', '所选JS配方字节已变化，请刷新。', 409)

        def operation(db):
            self.service.repo.lock(db, 'run')
            return self.snapshot(db, payload['snapshot_id'], value)
        return self.store.command(key, 'rule.packaged_source_analysis', payload, operation)

    def snapshot(self, db, snapshot_id, value, *, draft=None, release=None):
        """首分析和审核后试用读相同原字节；草稿/通道校验由调用者先完成。

        限额与未执行文件逐项保留；不把不支持的文件从项目分母静默移走。
        E实际分析须自己守硬期限，本层拒绝超过5000ms后才返回的迟到成功。
        """
        if not recipes.is_js_flow(value):
            c.fail('RULE_PACKAGED_SCOPE', '此读者不替代旧Python方法。', 409)
        availability = recipes.module(recipes.full_id(value)).availability()
        if type(availability) is not dict or availability.get('ready') is not True:
            c.fail('RULE_METHOD_UNAVAILABLE', '固定JS解析器制品尚未就绪，未派发或借其它解析器替代。', 503)
        if len(self.service.repo.list('run', db=db)) >= 100:
            c.fail('RULE_RUN_LIMIT', '运行已达100条，未删除或自动扩容。', 409)
        # 资源门是实际派发前置，不因磁盘分页充足或宿主工程通过而降低。
        if psutil.virtual_memory().available < 4 * 1024 ** 3:
            c.fail('RULE_RESOURCE_MEMORY', '可用物理内存不足原4GiB；未派发JS源码分析。', 409)
        projects = SecurityProjects(self.root, self.store)
        snapshot = projects.detail(snapshot_id, verify_sources=False)['snapshot']
        files, coverage, used = {}, [], 0
        for entry in snapshot['files']:
            kind = recipes.intake_kind(entry['path'], value)
            if kind is None:
                coverage.append({'path': entry['path'], 'state': 'not_applicable',
                    'reason': 'outside_selected_javascript_method'})
                continue
            if entry['bytes'] > 256 * 1024 or len(files) >= 128 or used + entry['bytes'] > 4 * 1024 * 1024:
                coverage.append({'path': entry['path'], 'state': 'not_run', 'reason': 'source_budget'})
                continue
            raw = projects.sources.read(snapshot['upload_id'], entry)
            if len(raw) != entry['bytes'] or c.digest(raw) != entry['sha256']:
                c.fail('RULE_SOURCE_CHANGED', 'JS来源原字节与快照不符。', 409)
            files[entry['path']] = raw
            used += len(raw)
        identity = recipes.identity(value)
        began = time.monotonic()
        output = prepare_analysis(recipes.analyze_project(files, value), files, value)
        seconds = time.monotonic() - began
        if seconds > 5:
            c.fail('RULE_ANALYSIS_DEADLINE', 'JS方法超过原5000ms界限，未接受迟到成功。', 409)
        if identity != recipes.identity(value):
            c.fail('RULE_ENGINE_CHANGED', 'JS方法执行期间字节身份发生变化。', 409)
        candidates, gaps, limitations = [], [], []
        for row in output['files']:
            candidates.extend(row['candidates']); gaps.extend(row['gaps'])
            limitations.extend(row.get('coverage_limitations', []))
            coverage.append({'path': row['path'], 'source_sha256': row['source_sha256'],
                'state': 'partial' if row['gaps'] else 'complete',
                'completion_scope': 'selected_method_only',
                'other_language_limitations': len(row.get('coverage_limitations', []))})
        partial = bool(gaps) or any(x['state'] == 'not_run' for x in coverage)
        return self.service._save(db, 'run', snapshot_id, {
            'snapshot_id': snapshot_id, 'project_id': snapshot['project_id'],
            'source_sha256': snapshot['source_sha256'], 'selection_sha256': snapshot['selection_sha256'],
            'draft_id': draft['id'] if draft else None, 'draft_sha256': draft['sha256'] if draft else None,
            'release_id': release['id'] if release else None,
            'origin': 'reviewed_rule_release_run' if release else 'reviewed_rule_trial' if draft else 'packaged_static_analysis',
            'recipe_id': recipes.full_id(value), 'recipe_sha256': c.digest(c.encoded(value)),
            'engine_sha256': identity, 'state': 'not_applicable' if not output['files'] else 'partial' if partial else 'completed',
            'coverage': coverage, 'candidates': candidates, 'gaps': gaps, 'coverage_limitations': limitations,
            'analysis_scope': output.get('analysis_scope'), 'cross_file_evidence': output.get('cross_file_evidence', []),
            **retained_evidence(output),
            'engine_reuse': output.get('engine_reuse'), 'analysis_seconds': seconds,
            'source_execution': False, 'model_calls': 0, 'trial_only': release is None,
            'security_confirmation': False,
            'summary': '固定JS源码方法的条件候选；未知身份、动态关系与覆盖缺口仍保留，未运行目标或确认漏洞。'})
