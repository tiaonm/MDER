# 联合交付纯数据渲染器：上游负责来源验证与保存，本模块只核导出边界并生成自包含HTML／ZIP。
"""Deterministic, self-contained exports of verified joint-delivery snapshots.

This module renders supplied immutable data. It does not query a repository,
start a manager, infer shared targets, or promote declarations into findings.
"""
from __future__ import annotations

from hashlib import sha256
from html import escape
from io import BytesIO
import json
from pathlib import PurePosixPath
import re
import unicodedata
from urllib.parse import quote
import zipfile

from .store import StoreError
from tools.delivery_guard import ShapeScanError, scan_archive_bytes

MAX_SOURCE_FILES = 512
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024
RESERVED = {'index.html', 'delivery.json', 'README.md', 'manifest.json'}
CHOICES = {'include': '纳入候选', 'exclude': '不纳入候选', 'defer': '暂缓'}
OUTCOMES = {'passed': '通过', 'failed': '失败', 'errors': '错误', 'skipped': '跳过'}


# 任何导出前提不足均拒绝提供可下载产物，不靠裁剪字段求通过。
def _fail(message):
    raise StoreError('JOINT_DELIVERY_EXPORT', message, 409)


# 派生JSON固定排序和换行，拒绝非有限值，便于绑定确定字节。
def _encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False) + '\n').encode('utf-8')


# 按实际成员字节计算摘要，展示名和路径不替代内容身份。
def _digest(raw):
    return sha256(raw).hexdigest()


# 缺事实显示未提供，bool明确翻译；不将None补零或补通过。
def _text(value):
    if value is None:
        return '未提供'
    if value is True:
        return '是'
    if value is False:
        return '否'
    if isinstance(value, (dict, list)):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False)
    return str(value)


# 动态文本及属性值统一HTML转义，材料中标签只能作为文字展示。
def _e(value):
    return escape(_text(value), quote=True)


# 段落内容经转义；css参数来自本渲染器固定类名，不直接取用户HTML。
def _paragraph(text, css=''):
    return '<p' + (' class="' + css + '"' if css else '') + '>' + _e(text) + '</p>'


# 每项作为文本输出，无条目时说明未提供，不声称没有风险或缺口。
def _list(rows):
    return '<ul>' + ''.join('<li>' + _e(row) + '</li>' for row in rows) + '</ul>' if rows else _paragraph('未提供。', 'muted')


# 表头与单元格均转义，长原值留给外层滚动布局，不插入材料内HTML。
def _table(headers, rows):
    return '<div class="table-wrap"><table><thead><tr>' + ''.join('<th scope="col">' + _e(item) + '</th>' for item in headers) + \
        '</tr></thead><tbody>' + ''.join('<tr>' + ''.join('<td>' + _e(item) + '</td>' for item in row) + '</tr>' for row in rows) + '</tbody></table></div>'


# 键和值逐项转义显示，原始对象结构仍在delivery.json中保留。
def _facts(rows):
    return '<dl>' + ''.join('<dt>' + _e(label) + '</dt><dd>' + _e(value) + '</dd>' for label, value in rows) + '</dl>'


# 成员须为有界bytes、规范包内相对路径，核NFC／大小写／文件目录冲突和保留名。
# 仅接受客户材料命名空间并拒绝具名管理／worker路径；实际内容来源由上游验证，不在此识别任意改名的内部材料。
def _sources(source_files):
    if type(source_files) is not dict or len(source_files) > MAX_SOURCE_FILES:
        _fail('交付原件数量超过上界或类型无效。')
    result, normal_names, total = {}, set(), 0
    for name, raw in source_files.items():
        if (type(name) is not str or not name or len(name) > 512 or any(char in name for char in '\\:<>"|?*')
                or any(ord(char) < 32 for char in name) or name.startswith('/')
                or any(part in {'', '.', '..'} or part[-1:] in {' ', '.'} for part in name.split('/'))
                or PurePosixPath(name).as_posix() != name):
            _fail('交付原件路径必须是普通包内相对路径。')
        if any(re.fullmatch(r'(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?', part, re.I) for part in name.split('/')):
            _fail('交付原件路径含保留名称。')
        normal = unicodedata.normalize('NFC', name).casefold()
        if normal in normal_names or normal in {item.casefold() for item in RESERVED}:
            _fail('交付原件路径冲突，不能覆盖报告或其他原件。')
        allowed = (name.startswith(('quality/current/', 'quality/baseline/'))
            or name in {'quality/planning.json', 'material/plan.json', 'material/confirmation.json',
                        'followup/comparison.json', 'followup/repairs.json'}
            or re.fullmatch(r'material/materials/material-[0-9]{3}\.txt', name))
        if not allowed or '/management/' in name or name.rsplit('/', 1)[-1].startswith('container-') or name.endswith('worker-receipt.json'):
            _fail('交付原件不属于本轮客户材料范围。')
        if type(raw) is not bytes or len(raw) > MAX_FILE_BYTES:
            _fail('交付原件须为有界的实际字节。')
        total += len(raw)
        if total > MAX_TOTAL_BYTES:
            _fail('交付原件总大小超过上界。')
        result[name], normal_names = raw, normal_names | {normal}
    # A file named a/b cannot coexist with a file named a/b/c.
    if any(unicodedata.normalize('NFC', '/'.join(name.split('/')[:index])).casefold() in normal_names
           for name in result for index in range(1, len(name.split('/')))):
        _fail('交付原件的文件与目录路径冲突。')
    return result


class _Report:
    # 只建立所选当前／基线运行到包前缀的映射，不推断未选运行或同目标关系。
    def __init__(self, core, files):
        self.core, self.files = core, files
        self.quality = core['projection'].get('quality')
        self.run_prefixes = {}
        if self.quality:
            self.run_prefixes[self.quality['run']['id']] = 'quality/current/'
            comparison = self.quality.get('comparison')
            if comparison:
                self.run_prefixes[comparison['baseline']['id']] = 'quality/baseline/'

    # 只有本包成员或固定即将生成文件才给相对链接，其余直接标未包含。
    def link(self, name, label=None):
        if name not in self.files and name not in RESERVED:
            return _e(label or name) + '（本包未包含）'
        return '<a href="' + escape(quote(name, safe='/'), quote=True) + '" download>' + _e(label or name) + '</a>'

    # 候选包路径还须SHA匹配才链接；内部未交付引用只展示限制、摘要、行号和转义摘录。
    def reference(self, ref):
        candidates = []
        if ref.get('material_id'):
            candidates.append('material/materials/' + ref['material_id'] + '.txt')
        original = ref.get('path')
        if isinstance(original, str):
            candidates += [original, 'quality/current/original/source/' + original]
            for job_id, prefix in self.run_prefixes.items():
                start = 'runtime/d18/jobs/' + job_id + '/'
                if original.startswith(start):
                    candidates.append(prefix + original[len(start):])
        located = next((name for name in candidates if name in self.files and _digest(self.files[name]) == ref.get('sha256')), None)
        label = ref.get('label') or ref.get('material_id') or original or '来源原件'
        body = self.link(located, label) if located else _e(label) + '；内部留存或本包未收录，不能依本包独立核验该原件'
        body += '；SHA256 ' + _e(ref.get('sha256'))
        if ref.get('line') is not None:
            body += '；行 ' + _e(ref['line'])
            if ref.get('end_line') is not None and ref['end_line'] != ref['line']:
                body += '–' + _e(ref['end_line'])
        if ref.get('quote') is not None:
            body += '<blockquote>' + _e(ref['quote']) + '</blockquote>'
        return body

    # 无引用时明确缺原件引用，不用报告自身补证据。
    def refs(self, refs):
        return '<ul class="references">' + ''.join('<li>' + self.reference(ref) + '</li>' for ref in refs) + '</ul>' if refs else _paragraph('未提供原件引用。', 'muted')

    # 逐缺口保留来源与下一步；空缺口列表也不宣称覆盖完整。
    def gaps(self, gaps, title):
        content = '<h3>' + _e(title) + '</h3>'
        if not gaps:
            return content + _paragraph('此来源未列出缺口；不据此宣称范围完整或已通过。')
        for gap in gaps:
            content += '<article class="gap"><h4>' + _e(gap['title']) + '</h4>' + _paragraph(gap['explanation'])
            content += _facts([('缺口标识', gap['id']), ('内容摘要', gap['sha256']), ('下一步', gap.get('next_action'))])
            content += self.refs(gap.get('source_refs', [])) + '</article>'
        return content

    # 处理说明只表示登记行为，不能关闭原问题或充当修复复测结论。
    def repairs(self, repairs):
        content = '<h3>操作者处理记录</h3>' + _paragraph('处理说明仅是操作者登记；不关闭原问题、待确认项或覆盖缺口。')
        if not repairs:
            return content + _paragraph('本次未选择处理记录。', 'muted')
        for note in repairs:
            content += '<article><h4>' + _e(note['id']) + '</h4>'
            content += _facts([('记录时间', note['created_at']), ('记录摘要', note['sha256']), ('处理类型', note['change_kind']),
                ('版本或材料引用', note['revision_ref']), ('绑定问题或缺口', note['issue']['id']), ('绑定内容摘要', note['issue']['sha256'])])
            content += _paragraph(note['description']) + _paragraph(note['notice'], 'notice') + '</article>'
        return content + '<p>' + self.link('followup/repairs.json', '所选处理记录快照') + '</p>'

    # 只统计所选一次运行，逐条观察、计划、比较与缺口分列；缺summary不补计数。
    def quality_section(self):
        quality = self.quality
        if quality is None:
            return '<section><h2>项目质量结果</h2>' + _paragraph('本次未选择质量来源，没有据此生成质量结果。', 'notice') + '</section>'
        subject, run = quality['subject'], quality['run']
        content = '<section><h2>项目质量结果</h2>' + self.subject(subject)
        content += _paragraph('以下计数只属于选定的一次运行；历史运行、复测、工程检查和材料候选不累加为覆盖分母。', 'notice')
        content += _facts([('运行', run['id']), ('执行生产者版本', run['producer_version']), ('导入快照', quality['import_id']),
            ('源码摘要', run['source_sha256']), ('项目登记版本', run['project_version']), ('原计划版本', run['plan_revision']),
            ('原计划摘要', run['plan_sha256']), ('环境版本', run['environment_revision']), ('环境摘要', run['environment_sha256']),
            ('执行镜像', run['image_id']), ('工作器摘要', run['worker_sha256']), ('补充套件摘要', run.get('suite_sha256')),
            ('本次测试目录', run.get('test_path')), ('执行时限（秒）', run.get('timeout_seconds')),
            ('开始登记时间', run['created_at']), ('结束时间', run['finished_at']), ('原任务状态', run['status']),
            ('原件可核', run['evidence_ready']), ('报告可用', run['report_available']), ('证据摘要', run['evidence_sha256']), ('清理观察', run['cleanup'])])
        if run.get('summary') is None:
            content += _paragraph('没有可用于统计的本次结果；不补造通过数量。')
        else:
            summary = run['summary']
            content += _table(['通过', '失败', '错误', '跳过', '本次总数'], [[summary.get(key) for key in ('passed', 'failed', 'errors', 'skipped', 'total')]])
        content += '<p>' + ' · '.join(self.link('quality/current/' + name, label) for name, label in
            [('report.md', '本次原报告'), ('logs.txt', '本次日志'), ('original/tests/junit.xml', '本次JUnit')]) + '</p>'
        content += _list(run.get('limitations', [])) + _list(run.get('diagnostics', []))
        content += '<details><summary>本次逐条用例观察</summary>' + _table(['类别', '名称', '观察'],
            [[row['classname'], row['name'], OUTCOMES.get(row['outcome'], row['outcome'])] for row in run.get('cases', [])]) + '</details>'
        content += self.planning(quality.get('planning'))
        content += self.comparison(quality.get('comparison')) + self.repairs(quality.get('repairs', []))
        content += self.gaps(quality.get('gaps', []), '保留的项目缺口')
        content += '<details><summary>本次运行的来源与内部证据边界</summary>' + self.refs(run.get('source_refs', [])) + '</details></section>'
        return content

    # 对象登记身份按快照显示，不能借报告生成时的当前登记替换旧版本。
    def subject(self, subject):
        return _facts([('登记对象', subject['name']), ('对象标识', subject['id']), ('对象类型', subject['kind']),
                       ('登记版本', subject['row_version']), ('版本引用', subject['revision'])])

    # 原计划事实／预期／未知与后续真实观察分别展示，不把计划声明写成已经执行。
    def planning(self, planning):
        content = '<h3>所选运行的原画像与计划</h3>' + _paragraph('这是保存计划时的事实和待核条件；与后续运行观察分别保留。')
        if not planning:
            return content + _paragraph('本包未提供原画像计划。')
        content += '<p>' + self.link('quality/planning.json', '画像与计划完整快照') + '</p>'
        content += _facts([('计划修订', planning.get('revision')), ('规则版本', planning.get('rule_version')), ('规则摘要', planning.get('rule_sha256'))])
        analysis = planning.get('analysis', {})
        for fact in analysis.get('profile', {}).get('facts', []):
            content += '<p><strong>' + _e(fact['label']) + '</strong>：' + _e(fact['value']) + '</p>'
        plan = analysis.get('plan', {})
        for scenario in plan.get('scenarios', []):
            content += '<details><summary>' + _e(scenario['title']) + '</summary>'
            content += _facts([('测什么', scenario.get('what')), ('选择原因', scenario.get('selection_reason')), ('预期依据', scenario.get('expected'))])
            content += '<h4>原执行条件</h4>' + _list(scenario.get('conditions', []))
            content += '<h4>原计划待核项</h4>' + _list(scenario.get('unknowns', []))
            content += '<h4>预期来源</h4>' + self.refs(scenario.get('expected_sources', [])) + '</details>'
        return content + '<h4>原计划共同缺口</h4>' + _list(plan.get('common_gaps', []))

    # 条件、共同／新增／移出用例和两侧原状态同时呈现；报告恢复不能升级为业务已修复。
    def comparison(self, comparison):
        content = '<h3>修复跟进与复测比较</h3>'
        if comparison is None:
            return content + _paragraph('本次未选择前后比较；不能根据当前通过结果推定先前问题已修复。')
        analysis = comparison['analysis']
        content += '<h4>' + _e(analysis['title']) + '</h4>' + _paragraph(analysis['explanation'], 'notice')
        content += _paragraph('报告恢复只说明平台报告交付恢复，不能作为目标业务缺陷已修复的结论。旧结果与全部缺口保留。', 'notice')
        content += _facts([('比较记录', comparison['id']), ('比较摘要', comparison['sha256']), ('比较生成时间', comparison['created_at']),
            ('旧运行', comparison['baseline']['id']), ('旧任务状态', comparison['baseline']['status']),
            ('旧报告可用', comparison['baseline']['report_available']), ('后续运行', comparison['candidate']['id']),
            ('后续任务状态', comparison['candidate']['status']), ('关联处理记录', comparison.get('repair_id'))])
        content += '<p>' + self.link('followup/comparison.json', '比较记录完整快照') + ' · ' + self.link('quality/baseline/report.md', '旧运行原报告') + '</p>'
        content += _table(['条件', '旧运行', '后续运行', '相同'], [[row['label'], row['before'], row['after'], row['equal']] for row in analysis['dimensions']])
        cases = analysis['cases']
        content += _table(['用例', '旧观察', '后续观察'], [[row.get('classname', '') + ' · ' + row.get('name', row['key']),
            OUTCOMES.get(row['before'], row['before']), OUTCOMES.get(row['after'], row['after'])] for row in cases['shared']])
        content += _facts([('共同用例数', len(cases['shared'])), ('新增用例', cases['added']), ('移出用例', cases['removed'])])
        content += _paragraph(comparison['notice']) + _list(analysis.get('limitations', []))
        content += self.gaps(comparison.get('remaining_gaps', []), '比较时保留的缺口')
        return content

    # 材料和取舍仍是声明／候选：确认须绑定原计划摘要且精确覆盖候选集，不等于控制有效。
    def material_section(self):
        material = self.core['projection'].get('material')
        if material is None:
            return '<section><h2>独立材料审查</h2>' + _paragraph('本次未选择材料来源，未生成控制验证或安全通过结论。', 'notice') + '</section>'
        plan, confirmation = material['plan'], material.get('confirmation')
        analysis = plan['analysis']
        content = '<section><h2>独立材料审查</h2>' + self.subject(material['subject'])
        content += _paragraph('材料内容和来源属于提供者声明。平台按有限规则提出候选；用户取舍不是控制实施验证、检查通过或执行许可。', 'notice')
        content += _facts([('所选材料计划', plan['id']), ('计划生成时间', plan['created_at']), ('计划摘要', plan['integrity_sha256']),
            ('计划时资产登记版本', plan.get('subject', {}).get('row_version')), ('计划时资产版本引用', plan.get('subject', {}).get('revision')),
            ('分析规则版本', analysis['rule_version']), ('分析规则摘要', analysis['rule_sha256']), ('规划依据', analysis.get('planning_basis'))])
        content += '<p>' + self.link('material/plan.json', '完整材料计划') + '</p>'
        content += '<h3>材料来源与版本</h3>'
        for fact in analysis['material_facts']:
            content += '<article><h4>' + _e(fact['name']) + '</h4>'
            content += _facts([('材料编号', fact['id']), ('提供者所述来源', fact['source']), ('材料版本', fact['version']),
                ('材料正文摘要', fact['sha256']), ('原文行数', fact['line_count'])])
            content += '<p>' + self.link('material/materials/' + fact['id'] + '.txt', '材料正文原件') + '</p></article>'
        decisions = {}
        content += '<h3>明确选择的取舍记录</h3>'
        if confirmation is None:
            content += _paragraph('本次未选择取舍记录；所有候选和缺口仍待确认。', 'notice')
        else:
            if confirmation['plan_id'] != plan['id'] or confirmation['plan_sha256'] != plan['integrity_sha256']:
                _fail('材料取舍记录与所选计划不一致。')
            for row in confirmation['decisions']:
                if row['candidate_id'] in decisions or row['choice'] not in CHOICES:
                    _fail('材料候选取舍存在重复或未知值。')
                decisions[row['candidate_id']] = row
            if set(decisions) != {row['id'] for row in analysis['candidates']}:
                _fail('材料取舍记录与候选集合不一致。')
            content += _facts([('取舍记录', confirmation['id']), ('记录时间', confirmation['created_at']), ('取舍记录摘要', confirmation['integrity_sha256'])])
            content += _paragraph(confirmation['notice'], 'notice') + '<p>' + self.link('material/confirmation.json', '取舍原记录') + '</p>'
        content += '<h3>平台候选、依据与待核内容</h3>'
        for candidate in analysis['candidates']:
            decision = decisions.get(candidate['id'])
            content += '<article><h4>' + _e(candidate['title']) + '</h4>'
            content += _facts([('候选标识', candidate['id']), ('选择原因', candidate['reason']), ('适用范围候选', candidate['scope']),
                ('预期候选', candidate['expected']), ('取舍', CHOICES[decision['choice']] if decision else '未选定'),
                ('取舍备注', decision['note'] if decision else '未提供')])
            for label, key in [('执行或审查条件', 'conditions'), ('所需证据', 'required_evidence'), ('待确认问题', 'questions'), ('仍保留的候选缺口', 'gaps')]:
                content += '<h5>' + label + '</h5>' + _list(candidate.get(key, []))
            for label, key in [('材料提及引用', 'source_refs'), ('明确要求引用', 'requirement_refs'), ('范围描述引用', 'scope_refs')]:
                content += '<h5>' + label + '</h5>' + self.refs(candidate.get(key, []))
            content += '</article>'
        content += '<h3>材料覆盖状态</h3>' + _table(['方向', '材料分析状态', '说明'],
            [[row['title'], '未提及，适用性待核' if row['status'] == 'not_mentioned' else '存在待确认候选', row['reason']] for row in analysis['coverage']])
        content += '<h3>材料分析共同缺口</h3>' + _list(analysis['gaps'])
        content += '<h3>分析方法限制</h3>' + _list(analysis['limitations'])
        content += self.repairs(material.get('repairs', [])) + self.gaps(material.get('gaps', []), '保留的材料待核内容')
        return content + '</section>'

    # 先核来源关系与所选两侧一致，再输出无脚本的离线页面及明确缺项；内嵌HTML／CSS原字符串不在注释维护中改写。
    def render(self):
        core, projection = self.core, self.core['projection']
        relation = projection['relation']
        if relation.get('same_target_verified') is not False or relation.get('kind') not in {'separate_objects', 'quality_only', 'material_only'}:
            _fail('本轮交付不支持未经核实的同目标联合结论。')
        expected_kind = ('separate_objects' if projection.get('quality') and projection.get('material') else
                         'quality_only' if projection.get('quality') else 'material_only' if projection.get('material') else None)
        if relation['kind'] != expected_kind:
            _fail('交付对象关系与实际所选来源不一致。')
        heading = {'separate_objects': '不同对象的来源并列展示', 'quality_only': '仅选择项目质量来源', 'material_only': '仅选择独立材料来源'}[relation['kind']]
        parts = ['<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; base-uri \'none\'; form-action \'none\'">',
            '<title>' + _e(core['title']) + '</title><style>',
            'body{margin:0;background:#f4f6f8;color:#18283a;font:16px/1.65 system-ui,sans-serif}main{max-width:1120px;margin:auto;padding:32px 22px}header,section{background:white;padding:24px;margin-bottom:22px;border:1px solid #dce3eb;border-radius:12px}h1,h2,h3{line-height:1.35}h1{font-size:30px}h2{font-size:24px}h3{margin-top:28px}h4{margin:12px 0}h5{font-size:15px;margin:14px 0 4px}a{color:#135ca5}p,li,dd,td,blockquote{overflow-wrap:anywhere;white-space:pre-wrap}dl{display:grid;grid-template-columns:180px minmax(0,1fr);gap:6px 14px}dt{font-weight:600}dd{margin:0}article{border-left:3px solid #b7c9db;padding:10px 16px;margin:14px 0;background:#fafcfe}.notice{background:#fff6df;border-left:4px solid #b98520;padding:14px}.muted{color:#526477}table{border-collapse:collapse;width:100%;font-size:14px}th,td{border:1px solid #dce3eb;text-align:left;vertical-align:top;padding:9px}th{background:#edf2f7}.table-wrap{overflow-x:auto}blockquote{border-left:2px solid #aebdca;padding-left:14px;color:#40556b;margin:8px 0}summary{cursor:pointer;font-weight:600}details{margin:16px 0}.references{font-size:13px}.file-index{font-size:13px}@media(max-width:640px){main{padding:14px 10px}header,section{padding:16px}dl{grid-template-columns:1fr}dd{margin-bottom:8px}}',
            '</style></head><body><main><header><h1>' + _e(core['title']) + '</h1>',
            _paragraph(heading, 'notice'), _paragraph(relation['explanation']),
            _paragraph('本报告固定所选来源的快照。两侧结果分别解释，不合成总分，不自动继承未选来源或关闭缺口。'),
            _facts([('交付记录', core['id']), ('生成时间', core['created_at']), ('交付生成器版本', core['producer_version']),
                    ('内容摘要', core['content_sha256']), ('来源投影摘要', projection['sha256'])]),
            '<p>' + self.link('delivery.json', '完整交付快照') + ' · ' + self.link('manifest.json', '文件摘要清单') + ' · ' + self.link('README.md', '包内阅读说明') + '</p></header>',
            self.quality_section(), self.material_section(), '<section><h2>未选择或缺失的部分</h2>',
            _list([item['id'] + '：' + item['explanation'] for item in projection.get('missing', [])]),
            '<h2>本次交付的共同限制</h2>', _list(projection.get('limitations', [])),
            _paragraph('内部管理、工作器和环境收尾原件按摘要引用，未自动加入客户包；本包不能独立复核未包含的内部原件。本次生成报告本身没有新增目标执行。'),
            '</section><section><h2>包内文件</h2><ul class="file-index">']
        parts += ['<li>' + self.link(name) + '；SHA256 ' + _e(_digest(raw)) + '；' + str(len(raw)) + ' 字节</li>' for name, raw in sorted(self.files.items())]
        parts.append('</ul></section></main></body></html>')
        return ''.join(parts).encode('utf-8')


# 先验证成员边界，再渲染与生成完整manifest；报告和JSON只是同一来源快照的派生工件。
# 固定ZIP时间、属性和顺序支持同环境字节复现，最终对实际ZIP全JSON再过路径门后返回。
def build_exports(core, source_files):
    """Return HTML and ZIP bytes; callers own source validation and persistence."""
    if (type(core) is not dict or core.get('record_type') != 'joint_delivery.v1'
            or not isinstance(core.get('id'), str) or not re.fullmatch('jd-[0-9a-f]{32}', core['id'])
            or type(core.get('projection')) is not dict or core['projection'].get('schema') != 'joint-delivery-projection/v1'):
        _fail('联合交付快照格式不完整。')
    files = _sources(source_files)
    try:
        report = _Report(core, files).render()
        delivery = _encoded(core)
    except (KeyError, TypeError, ValueError, UnicodeError, RecursionError):
        _fail('联合交付的所选来源字段无法完整呈现。')
    readme = ('# 联合交付快照\n\n请解压完整文件夹后打开 index.html；无需连接控制台或网络。\n\n'
        'delivery.json 保存本次来源选择及报告快照；manifest.json 逐项列出其余所有文件的 SHA256 和字节数。\n\n'
        'quality/current 和 quality/baseline 保留已核验客户结果包的原成员字节；未选择或无法包含的原件明确列为缺项。'
        'material 保存本次选择的材料、候选计划及取舍记录。followup 保存明确选择的处理和比较记录。\n\n'
        '不同对象分别解释，未建立同目标版本和环境绑定；质量计数仅属于所选的一次运行。材料声明与用户取舍不代表控制已验证。'
        '报告恢复不代表目标业务已修复，原失败和覆盖缺口继续保留。\n\n'
        '内部原件只列摘要及留存说明；未包含的内部原件不能依本包独立核验。本次报告生成未执行目标。\n').encode('utf-8')
    payload = {**files, 'index.html': report, 'delivery.json': delivery, 'README.md': readme}
    payload['manifest.json'] = _encoded({'schema': 'joint-delivery-manifest/v1', 'delivery_id': core['id'],
        'files': [{'path': name, 'sha256': _digest(raw), 'bytes': len(raw)} for name, raw in sorted(payload.items())]})
    if any(len(raw) > MAX_FILE_BYTES for raw in payload.values()) or sum(map(len, payload.values())) > MAX_TOTAL_BYTES:
        _fail('完整交付包大小超过上界。')
    output = BytesIO()
    with zipfile.ZipFile(output, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for name, raw in sorted(payload.items()):
            # 封包不取当前文件时间，避免仅打包时刻变化造成包摘要漂移。
            entry = zipfile.ZipInfo(name, (1980, 1, 1, 0, 0, 0))
            entry.create_system, entry.compress_type, entry.external_attr = 3, zipfile.ZIP_DEFLATED, 0o100644 << 16
            archive.writestr(entry, raw, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
    result = output.getvalue()
    try:
        # 扫描真实最终包而非仅扫描source_files，派生delivery.json等成员同样必须通过。
        checked = scan_archive_bytes(result)
        if checked.get('portability_passed') is not True:
            _fail('实际交付包未通过全部 JSON 路径校验，未生成可下载结果。')
    except ShapeScanError:
        _fail('实际交付包边界或全部 JSON 校验未完成，未生成可下载结果。')
    return report, result
