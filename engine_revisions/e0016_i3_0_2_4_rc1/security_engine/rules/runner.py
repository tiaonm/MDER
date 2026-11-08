# 已准入字节清单的纯规则分析流水线：核身份→语法→绑定→抽象求解→静态候选／覆盖，未执行项目源码。
"""Pure, bounded rule-stage analysis of an explicitly admitted byte inventory."""
from dataclasses import asdict
import time
from engine_protocol.rules import RuleJob, digest, require
from security_engine.source import prepare_owned
from security_engine.semantics.ir import SourcePermit, Program
from security_engine.semantics.limits import Budget, Bounds, BudgetStop
from .framework import lower as py_lower
from .js_trivia import lower as js_lower
from .catalog import Catalogue
from .bindings import ModelBindings
from .engine import RuleEngine
from .evidence import candidates, location


def publication_rules(project_facts, selected):
    """规划是适用性约束，不得把未选规则晋级成发布权限。"""
    requested=set(selected)
    if project_facts is None:return sorted(requested)
    scheduled={r for p in project_facts['plans']if p['execution']=='scheduled_native'for r in p['rule_ids']}
    return sorted(requested.intersection(scheduled))


# 精确核文件集合／字节和规则模型摘要，再逐文件降级；可选项目地图只从同批事实形成，不新增检测执行。
def analyze(document, raw_files, rule_document, model_document, *, cancelled=None, bounds=None,
            project_inventory=None, auxiliary_configs=()):
    started = time.monotonic()
    job = RuleJob.parse(document)
    catalogue = Catalogue.parse(rule_document, model_document)
    require((catalogue.rule_sha, catalogue.model_sha) == (job.rule_pack_sha256, job.model_pack_sha256), 'RULE_PACK_CHANGED')
    require(set(job.selected_rules) <= {r['id'] for r in catalogue.rules}, 'RULE_SELECTION_UNKNOWN')
    entries = {r['path']: r for r in job.files}
    require(set(entries) == set(raw_files), 'RULE_SOURCE_SET')
    for p, row in entries.items():
        require(type(raw_files[p]) is bytes and len(raw_files[p]) == row['bytes'] and digest(raw_files[p]) == row['sha256'], 'RULE_SOURCE_CHANGED')
    binding = {'workspace_id': job.workspace, 'project_id': job.project_id, 'snapshot_id': job.snapshot_id}
    table = {**binding, 'files': [{'path': r['path'], 'language_hint': r['language'],
        'content_ref': {'schema': 'se.content_ref/1', 'protocol_version': '1.0.0-rc1', **binding,
                        'content_id': 'content.' + r['sha256'], 'bytes': r['bytes'], 'sha256': r['sha256']}}
        for r in job.files]}
    permit = SourcePermit(tuple(sorted(binding.items())), frozenset((r['path'], r['sha256'], r['language']) for r in job.files), 'native-source-rules/0.2.0-rc1')
    budget = Budget(bounds or Bounds(), cancelled=cancelled)
    units, coverage, failures, framework_facts = [], [], [], {}
    control = None
    for row in job.files:
        if control:
            coverage.append({**row, 'state': 'not_run', 'reasons': [control]})
            continue
        try:
            budget.poll(force=True)
            source = prepare_owned(table, row['path'], raw_files[row['path']])
            if row['language'] == 'python':
                unit, facts = py_lower(source, permit, budget)
                framework_facts[row['path']] = facts
            else:
                unit = js_lower(source, permit, budget)
            units.append(unit)
            coverage.append({**row, 'state': unit.processing_state,
                             'reasons': sorted({d.reason for d in unit.diagnostics})})
        except BudgetStop as exc:
            control = exc.reason if exc.reason in ('cancelled', 'job_deadline') else None
            coverage.append({**row, 'state': 'not_run', 'reasons': [exc.reason]})
        except (ValueError, UnicodeError) as exc:
            code = getattr(exc, 'reason', 'source_decode_or_permission')
            failures.append({'path': row['path'], 'code': code})
            coverage.append({**row, 'state': 'failed', 'reasons': [code]})
    output, suppressed, diagnostic_rows, activations, gaps = [], 0, [], [], []
    project_facts=None
    analysis_state = 'partial'
    if units and not control:
        try:
            # 私有辅助配置不是源码或公共wire；仅显式typed原件，M另核job/inventory/执行签名。
            bindings = ModelBindings(Program(tuple(units)), catalogue, budget, framework_facts,
                                     auxiliary_configs=auxiliary_configs)
            transformed=bindings.transform()
            if project_inventory is not None:
                from security_engine.project.build import index
                project_facts=index(bindings,coverage,job,project_inventory)
            active_rules=publication_rules(project_facts,job.selected_rules)
            engine = RuleEngine(transformed, permit, budget, catalogue, bindings)
            private = engine.run()
            control = engine.stop_reason
            if not control:
                output, suppressed, gaps = candidates(engine, catalogue, active_rules, entries, raw_files, job)
            activations = [{'model': m, 'target': t} for m, t in sorted(bindings.activations)]
            for d in private.diagnostics:
                diagnostic_rows.append({'code': d.reason, 'location': location(d.origin, entries, raw_files)})
            for fn in private.functions:
                if fn.processing_state != 'complete':
                    path = engine.resolver.functions[fn.function_id].path
                    for row in coverage:
                        if row['path'] == path and row['state'] == 'complete': row['state'] = 'partial'
                        if row['path'] == path: row['reasons'] = sorted(set(row['reasons']) | set(fn.reasons))
            gaps.extend('未闭合调用：' + engine.resolver.functions[f].path + ':' + s for f, s in sorted(engine.graph.unresolved_sites))
            gaps.extend('绑定不唯一：' + p + ':' + n for p, n in sorted(bindings.ambiguities))
            analysis_state = 'complete' if private.processing_state == 'complete' and all(r['state'] == 'complete' for r in coverage) and not gaps else 'partial'
        except BudgetStop as exc:
            control = exc.reason if exc.reason in ('cancelled', 'job_deadline') else None
            gaps.append(exc.reason)
    if control:
        output = []  # Never publish incomplete cancellation output as a normal run.
        gaps.append(control)
    result={'schema': 'se.rule_result/1', 'engine': 'native-sast', 'engine_version': '0.2.0-rc1',
        'rule_stage_version': '0.2.0-rc1', 'task_id': job.task_id, 'workspace': job.workspace,
        'snapshot_id': job.snapshot_id, 'source_execution': False, 'security_confirmation': False,
        'rule_pack_sha256': catalogue.rule_sha, 'model_pack_sha256': catalogue.model_sha,
        'composition_sha256': job.composition_sha256, 'selected_rules': list(job.selected_rules),
        'analysis_state': analysis_state, 'control_stop': control, 'observations': output,
        'observation_count': len(output), 'coverage': coverage, 'tool_errors': failures,
        'diagnostics': diagnostic_rows[:10000], 'model_activations': activations,
        'sanitizer_suppressed_path_count': suppressed,
        'gaps': sorted(set(gaps))[:10000] + ['不覆盖所有框架/动态导入/反射/运行时权限与部署；无候选不等于安全。',
            'HTTP来源以字符串路径为基础；NoSQL结构/操作符是需复核的对象类型条件分支，不是精确对象类型推导；隐式转换、副作用、驱动版本及接收者仍有缺口。',
            '模板正文接口与显式autoescape配置分开；HTML/Dust/EJS模板文件正文、数据库存储到渲染的链路和具体输出上下文未全量建模。'],
        'limits': asdict(budget.bounds), 'elapsed_ms': round((time.monotonic() - started) * 1000, 3)}
    if project_inventory is not None and project_facts is not None and not control:
        from security_engine.project.build import finish
        from engine_protocol.project import bundle
        return bundle(result,finish(project_facts,result,job,raw_files,project_inventory))
    return result
