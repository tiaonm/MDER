# 把实际抽象参数支撑链投影为有界静态候选；保留条件和缺口，绝不把静态路径称运行trace或安全确认。
"""Actual abstract argument/evidence edges -> bounded, explicitly static paths."""
from engine_protocol.rules import digest, validate_span
from security_engine.semantics.ir import stable_id
from .arguments import primary_argument
from .usage_arguments import select_usage
from .path_effects import effect_indices, VARIADIC, PATH_CLASSES
from security_engine.diagnostics import emit as diagnostic


# 精确源跨度先按清单和当前字节校验；文件级原点不补成伪造行列。
def location(origin, entries, data):
    if origin.kind != 'span':
        return None
    span = dict(origin.coordinates)
    validate_span(span, entries[origin.path], data[origin.path])
    return {'path': origin.path, 'sha256': origin.file_sha256, 'bytes': entries[origin.path]['bytes'],
            'span': span, 'start': {'line': span['start_line'], 'col': span['start_column_byte'] + 1, 'offset': span['start_byte']},
            'end': {'line': span['end_line'], 'col': span['end_column_byte'] + 1, 'offset': span['end_byte']}}


# 沿真实证据父边回溯指定来源token，限制路径／步数／摘要深度；净化只有上下文与下游支撑闭合才抑制。
def paths_for(engine, request, argument_index, token, rule, entries, data, *, sanitizer_context=None):
    start = request.argument_steps[argument_index] if argument_index < len(request.argument_steps) else None
    queue = [(start, ())] if start else []
    paths, gaps, safe = [], set(), 0
    model_steps = {stable_id('proof', caller, context, site): descriptor
                   for (caller, context, site), (descriptor, _) in engine.model_calls.items()}
    cap = engine.budget.bounds
    while queue and len(paths) < cap.witness_paths:
        engine.budget.poll()
        key, chain = queue.pop()
        step = engine.evidence.get(key)
        if step is None or key in chain:
            gaps.add('missing_or_cyclic_support')
            continue
        chain = (*chain, key)
        descriptor = model_steps.get(key)
        sanitizer_applies = descriptor and rule['cwe'] in descriptor['sanitizes']
        if sanitizer_applies and sanitizer_context == 'query_code' and descriptor['returns_type'] == 'str':
            sanitizer_applies = False  # String(...) does not make a code grammar safe.
        if sanitizer_applies:
            downstream = [engine.evidence[x] for x in chain[:-1]]
            html_context_ok = rule['cwe'] != 'CWE-79' or all(x.operation in ('name', 'assign', 'declare') for x in downstream)
            if html_context_ok and not any(x.unknowns or x.summary_refs for x in downstream):
                safe += 1
                continue
        if step.summary_refs:
            gaps.add('summary_transition_requires_review')
            if sum(bool(engine.evidence[x].summary_refs) for x in chain) >= cap.explanation_depth:
                gaps.add('summary_explanation_depth')
                continue
        if step.unknowns:
            gaps.update(step.unknowns)
        if step.operation == 'rule_source' and token in step.sources:
            actual = []
            for item in reversed(chain):
                record = engine.evidence[item]
                point = location(record.origin, entries, data)
                if point is None:
                    gaps.add('support_without_precise_span')
                    continue
                actual.append({'id': record.id, 'operation': record.operation, 'location': point,
                               'model_refs': list(record.model_refs), 'summary_refs': list(record.summary_refs),
                               'unknown_reasons': sorted(record.unknowns)})
            paths.append(actual)
            continue
        parents = [p for p in step.parents if p in engine.evidence and token in engine.evidence[p].sources]
        if not parents:
            gaps.add('support_leaf_not_external_source')
            continue
        if len(chain) >= cap.witness_steps:
            gaps.add('witness_step_budget')
            continue
        for parent in parents:
            queue.append((parent, chain))
        engine.budget.queue(len(queue))
    if queue:
        gaps.add('witness_path_budget')
    return paths, sorted(gaps), bool(safe and not paths and not gaps)


def widened_path_support(engine, request, index, entries, data):
    """TOP不改窄：仅沿精确路径模型的实际实参父边恢复已有具名来源支撑。"""
    start = request.argument_steps[index] if index < len(request.argument_steps) else None
    if start is None:
        return {}, ()
    calls = {stable_id('proof', caller, context, site): (model, actual)
             for (caller, context, site), (model, actual) in engine.model_calls.items()}
    cap = engine.budget.bounds
    queue, found, seen = [(start, (), False)], {}, set()
    processed = 0
    while queue:
        engine.budget.poll()
        key, chain, crossed = queue.pop()
        if (key, crossed) in seen or key in chain:
            continue
        seen.add((key, crossed)); processed += 1
        if processed > cap.witness_steps * cap.witness_paths or len(chain) >= cap.witness_steps:
            # 超界不把截断后的任意标签当已知来源；既有Value的*和缺口原样保留。
            return {}, ('path_source_support_budget',)
        step = engine.evidence.get(key)
        if step is None or step.summary_refs:
            continue
        chain = (*chain, key)
        if step.operation == 'rule_source' and crossed:
            for token in step.sources & engine.bindings.sources.keys():
                source = engine.bindings.sources[token]
                if source['origin'] != step.origin or source.get('function_id') != step.function_id:
                    continue
                actual, reasons = [], set()
                for ident in reversed(chain):
                    record = engine.evidence[ident]
                    point = location(record.origin, entries, data)
                    if point is None:
                        break  # 恢复支撑必须每步有真实精确跨度，不补造缺失位置。
                    reasons.update(record.unknowns)
                    actual.append({'id': record.id, 'operation': record.operation, 'location': point,
                        'model_refs': list(record.model_refs), 'summary_refs': list(record.summary_refs),
                        'unknown_reasons': sorted(record.unknowns)})
                else:
                    paths, gaps = found.setdefault(token, ([], set()))
                    if len(paths) < cap.witness_paths:
                        paths.append(actual); gaps.update(reasons)
                    if len(found) > cap.sources:
                        return {}, ('path_source_support_budget',)
            continue
        if key in calls:
            model, actual = calls[key]
            bound = engine.bindings.calls.get(actual.site, {})
            target = bound.get('target') or ''
            registered = engine.catalogue.resolve(engine.resolver.functions[actual.caller].language,
                                                   target, roles={'flow', 'constructor'})
            if (model['role'] not in ('flow', 'constructor') or bound.get('model', {}).get('id') != model['id']
                    or registered != model or engine.catalogue.model_sha not in step.model_refs
                    or actual.caller != step.function_id or actual.origin != step.origin
                    or not (target in VARIADIC or target in PATH_CLASSES or target.startswith('pathlib.Path.'))):
                continue
            indices = effect_indices(actual, model, target)
            if indices is None:
                continue  # 展开/重复等不支持关系不能获得确定的实参流边。
            parents = set(step.parents) & {actual.argument_steps[i] for i in indices if i < len(actual.argument_steps)}
            crossed = True
        elif step.operation in ('name', 'assign', 'declare'):
            parents = step.parents
        elif step.operation == 'logical':
            # 逻辑缺省值是原求值器实际返回的值分支，不是调用或属性协议。
            # 只在该节点本身仍有具名来源时沿实际已记录父边回溯；不能从TOP、
            # 未求值右枝、条件控制来源或另一个未知值凭标签恢复数据传播。
            carried = step.sources & engine.bindings.sources.keys()
            if not carried or '*' in step.sources:
                continue
            parents = tuple(parent for parent in step.parents if parent in engine.evidence
                            and engine.evidence[parent].sources & carried)
        else:
            # 尤其不能穿过未知调用、属性读取、隐式转换或未证明摘要去猜返回关系。
            continue
        queue.extend((parent, chain, crossed) for parent in sorted(parents))
        engine.budget.queue(len(queue))
    return found, () if found else ('path_known_source_support_not_closed',)


# 具名关键字优先于模型位置参数，缺参或被其他关键字占位时返回未知索引。
def argument(request, model):
    return primary_argument(request, model)


def field_value(value, name, state, bounds):
    values = []
    heap = dict(state.heap)
    for address in value.points:
        obj = heap.get(address)
        if obj and obj.plain:
            values.append(obj.read(name, bounds))
    if not values:
        return None
    result = values[0]
    for other in values[1:]:
        result = result.join(other, bounds)
    return result


def container_sources(value, state, bounds, depth=0, seen=frozenset()):
    """Only the declared shell argv-to-command conversion, not arbitrary objects."""
    if depth >= bounds.field_depth:
        return value
    heap = dict(state.heap)
    result = value
    for address in value.points - seen:
        obj = heap.get(address)
        if obj and obj.plain:
            for name, child in obj.fields:
                if name.isdecimal():
                    result = result.join(container_sources(child,state,bounds,depth+1,seen|{address}),bounds)
    return result


# 按模型明确选项核条件；动态算法、autoescape或shell条件按各自规则保留缺口，不临时猜值。
def condition(request, model, engine):
    if model['condition'] in ('autoescape_disabled','autoescape_configure'):
        index = argument(request, model)
        if model['condition'] == 'autoescape_configure' and len(request.arguments) == 1:
            index = 0  # configure([path], options): path is genuinely optional.
        option = field_value(request.arguments[index], 'autoescape', request.state, engine.budget.bounds) if index is not None else None
        if option is None or option.constants is None:
            return False, ['模板autoescape选项未能静态确定；不把未知配置当明确关闭。']
        if not option.constants or not all(x.kind == 'bool' and x.value is False for x in option.constants):
            return False, []
        return True, ['只确认源码明确关闭自动转义；实际配置生效范围、输出上下文与手工编码仍须复核，不等于模板正文注入。']
    if model['condition'] == 'shell_true':
        value = request.arguments[request.labels.index('shell')] if 'shell' in request.labels else None
        if value is None and engine.resolver.functions[request.caller].language == 'javascript':
            for options in reversed(request.arguments[1:]):
                option = field_value(options, 'shell', request.state, engine.budget.bounds)
                if option is not None:
                    value = option
                    break
        if value is None:
            return False, []  # no declared shell switch: do not call argv an injection
        constants = {a.value for a in value.constants} if value.constants is not None else None
        if constants == {False} or constants == {None}:
            return False, []
        return True, [] if constants == {True} else ['shell条件未能静态确定为真；只保留条件候选。']
    if model['condition'] == 'weak_digest':
        fn = engine.resolver.functions[request.caller]
        if fn.language == 'python' and 'usedforsecurity' in request.labels:
            value = request.arguments[request.labels.index('usedforsecurity')]
            if value.constants is not None and {x.value for x in value.constants} == {False}:
                return False, []
        if fn.language == 'javascript':
            if not request.arguments or request.arguments[0].constants is None:
                return False, ['摘要算法动态未知，未猜测算法。']
            if not {x.value for x in request.arguments[0].constants} & {'md5', 'sha1', 'MD5', 'SHA1'}:
                return False, []
        return True, ['必须复核是否用于安全目的；非安全校验、缓存用途不能据此确认风险。']
    return True, []


# 只递归有界普通查询字段，区分结构与代码文本上下文；类型保证按来源和用途分别约束。
def nosql_sources(value, state, bounds, *, depth=0, seen=frozenset(), context='query_structure'):
    """Inspect only bounded plain query fields; update values are not the filter.

    HTTP object/operator shape remains a conditional branch. Known String or
    numeric conversions may exclude structure injection; only numeric ones can
    exclude code-text composition. Never execute a query or template.
    """
    purposes=('nosql_numeric:',)if context=='query_code'else ('nosql_numeric:','nosql_scalar:')
    found = {token: context for token in value.sources if not any(p+token in value.guarantees or p+'*'in value.guarantees for p in purposes)}
    if depth >= bounds.field_depth:
        return found
    heap = dict(state.heap)
    for address in value.points - seen:
        obj = heap.get(address)
        if not obj or not obj.plain:
            continue
        for name, child in obj.fields:
            mode = 'query_code' if name == '$where' or context == 'query_code' else context
            for token, kind in nosql_sources(child, state, bounds, depth=depth+1, seen=seen | {address}, context=mode).items():
                if kind == 'query_code' or token not in found:
                    found[token] = kind
    return found


# 仅所选规则的已绑定sink进入候选，精确来源／目标位置必须闭合；摘要和条件进入指纹，缺支撑仍标需复核。
def candidates(engine, catalogue, selected, entries, data, job):
    rules = {r['id']: r for r in catalogue.rules if r['id'] in selected}
    output, suppressed, incomplete = {}, 0, []
    for descriptor, request in engine.sinks.values():
        engine.budget.poll()
        possible = getattr(engine.bindings, 'possible_calls', {}).get(request.site)
        assumed = descriptor['id'] == 'e-i3.possible-sequelize-query'
        bound = engine.bindings.calls.get(request.site) or (possible if assumed else {}) or {}
        if assumed and (not possible or not possible.get('provenance') or not possible.get('reasons')):
            # 假设模型不凭标签自行启用；真实构造/字段/导出/消费支撑缺失就不发布。
            continue
        if assumed:
            try:
                supported = all(location(point, entries, data) is not None for point in possible['provenance'])
            except (KeyError, ValueError):
                supported = False
            if not supported:
                incomplete.append(request.origin.path + ':' + request.site + ':possible_receiver_provenance_invalid')
                continue
            mapped = getattr(engine.bindings, '_mapped_call_ids', None)
            if mapped is not None and request.site not in mapped:
                incomplete.append(request.origin.path + ':' + request.site + ':possible_receiver_call_not_in_map')
                continue
        if descriptor['rule'] not in rules:
            diagnostic('publication', origin=request.origin, function_id=request.caller, context=request.context,
                       node_id=request.site, operation='candidate_gate', model_id=descriptor['id'],
                       reason='rule_not_selected_or_scheduled', observed=True)
            continue
        rule = rules[descriptor['rule']]
        ambient = 'ambient_lexical_binding_unavailable' in request.state.unknowns
        permitted, conditions = condition(request, descriptor, engine)
        if (engine.resolver.functions[request.caller].language == 'javascript'
                and any(m['id'] == 'e-i3.node-abort-timeout' for m in catalogue.models)):
            conditions.append('Node内建API模型仅在准确目标运行时及版本确实提供相应对象时适用；未启动目标核实console/AbortSignal存在，未声明其副作用为纯。')
        if not permitted:
            diagnostic('publication', origin=request.origin, function_id=request.caller, context=request.context,
                       node_id=request.site, operation='candidate_gate', model_id=descriptor['id'],
                       reason='model_condition_not_satisfied', observed=True)
            incomplete.extend(conditions)
            continue
        if 'python_module_file_context_assumed' in request.state.unknowns:
            conditions.append('Python文件模块__file__仅采用条件性字符串未知；模块初始化、交互式/嵌入式环境是否提供该元数据未证明。')
        if 'python_module_name_context_assumed' in request.state.unknowns:
            # 条件模块上下文不能被解释成目标实际以脚本启动；缺口与候选前提同时保留。
            conditions.append('Python模块__name__仅采用条件性字符串未知；未设为__main__，脚本入口及初始化成功仍须复核。')
        if ambient:
            conditions.append('开放函数未提供祖先词法环境；仅在相关模块/闭包单元已初始化并正常完成前置求值时适用，可能未绑定和异常仍保留。')
        sink = location(request.origin, entries, data)
        if sink is None:
            incomplete.append('目标调用没有精确原文位置；未补造候选。')
            continue
        token_contexts, recovered = {}, {}
        if descriptor['role'] == 'structural' or descriptor['condition'] in ('autoescape_disabled','autoescape_configure'):
            tokens = (None,)
        else:
            # 主槽位为None可能来自展开/重复/碰撞，必须先核真实调用形状并原位登记缺口。
            # 不能在select_usage前只记通用“缺参”后跳过，从而丢失具体原因和调用位置。
            target = bound.get('target')
            selection = select_usage(request, descriptor, target, engine.budget.bounds)
            diagnostic('usage', origin=request.origin, function_id=request.caller, context=request.context,
                       node_id=request.site, operation='usage_selection', target=target, model_id=descriptor['id'],
                       value=selection.value, arguments=request.arguments,
                       reason=('usage_suppressed' if selection.suppressed else 'usage_value_unresolved'
                               if selection.value is None else 'usage_slot_selected'), observed=True)
            conditions.extend(selection.conditions)
            # 参数/对象槽位缺口同时进入原规则结果与既有项目地图，不增加公共字段。
            for reason in selection.gaps:
                incomplete.append(request.origin.path + ':' + request.site + ':' + reason)
                engine.bindings.usage_gaps.append((request.origin, request.caller, request.site, reason))
            if selection.suppressed or selection.value is None:
                continue
            index, value = selection.index, selection.value
            if rule['cwe'] == 'CWE-22':
                conditions.append('文件路径/根目录的实际约束、符号链接、目录授权和运行时API版本尚须复核；规范化不证明安全。')
            token_arguments = {t:index for t in value.sources & engine.bindings.sources.keys()}
            if rule['cwe'] == 'CWE-22' and '*' in value.sources:
                recovered, support_gaps = widened_path_support(engine, request, index, entries, data)
                incomplete.extend(request.origin.path + ':' + request.site + ':' + g for g in support_gaps)
                engine.bindings.usage_gaps.extend((request.origin, request.caller, request.site, g) for g in support_gaps)
                if recovered:
                    conditions.append('抽象来源集合仍为TOP；仅按已登记路径组合模型和原实参证据恢复具名来源支撑，未知前缀/副作用与目录包含均未证明。')
                token_arguments.update({token:index for token in recovered})
            if descriptor['condition'] == 'nosql_filter':
                token_contexts = {t:kind for t,kind in nosql_sources(value,request.state,engine.budget.bounds).items()
                                  if t in engine.bindings.sources}
                token_contexts = {t:kind for t,kind in token_contexts.items() if kind == 'query_code'
                                  or not engine.bindings.sources[t]['target'].startswith(('express.request.params', 'builtin.process.argv'))}
                token_arguments = {t:index for t in token_contexts}
                conditions.append('查询对象/操作符类型及驱动转换、模式/服务端脚本能力须复核；未证明输入只能是合法标量。')
            if descriptor['condition'] == 'code_arguments':
                # Function(...parameters, body): all supplied strings are parsed
                # as code grammar. Do not mistake the first argument for body.
                for at, part in enumerate(request.arguments[:128]):
                    token_arguments.update({t:at for t in part.sources & engine.bindings.sources.keys()})
            if descriptor['condition']=='shell_true' and engine.resolver.functions[request.caller].language=='javascript' and len(request.arguments)>1:
                argv = container_sources(request.arguments[1],request.state,engine.budget.bounds)
                token_arguments.update({t:1 for t in argv.sources & engine.bindings.sources.keys()})
            tokens = tuple(sorted(token_arguments))
            if not tokens:
                diagnostic('publication', origin=request.origin, function_id=request.caller, context=request.context,
                           node_id=request.site, operation='candidate_gate', target=target, model_id=descriptor['id'],
                           value=value, reason='no_named_registered_source', observed=True)
        for token in tokens:
            if token in recovered:
                paths, recovered_gaps = recovered[token]
                gaps, safe = sorted(set(recovered_gaps) | {'known_path_source_support_under_top'}), False
            else:
                paths, gaps, safe = ([], [], False) if token is None else paths_for(engine, request, token_arguments[token], token, rule, entries, data,
                                                                                   sanitizer_context=token_contexts.get(token))
            if token is not None:
                gaps = sorted(set(gaps) | set(selection.gaps))
            if ambient:
                gaps = sorted(set(gaps) | {'ambient_lexical_binding_unavailable'})
            if safe:
                diagnostic('publication', origin=request.origin, function_id=request.caller, context=request.context,
                           node_id=request.site, operation='candidate_gate', model_id=descriptor['id'],
                           reason='sanitized_support_suppressed', observed=True)
                suppressed += 1
                continue
            source = engine.bindings.sources.get(token) if token else None
            source_location = location(source['origin'], entries, data) if source else None
            if token and not source_location:
                incomplete.append('外部来源缺少可核位置，未补成精确数据关系。')
                continue
            if token and not paths:
                gaps = sorted(set(gaps) | {'static_support_not_fully_expanded'})
            if assumed:
                if token is None or not paths:
                    incomplete.append(request.origin.path + ':' + request.site + ':possible_receiver_support_not_closed')
                    diagnostic('publication', origin=request.origin, function_id=request.caller, context=request.context,
                               node_id=request.site, operation='candidate_gate', target=bound.get('target'),
                               model_id=descriptor['id'], reason='possible_receiver_support_not_closed', observed=True)
                    continue
                gaps = sorted(set(gaps) | set(possible['reasons']) | {'possible_receiver_identity'})
            identity = {'rule': rule['id'], 'path': sink['path'], 'source_sha256': sink['sha256'],
                        'start': sink['start'], 'end': sink['end'], 'source_token': token,
                        'rule_pack_sha256': catalogue.rule_sha, 'model_pack_sha256': catalogue.model_sha}
            fingerprint = digest(identity)
            output[fingerprint] = {'schema': 'se.rule_candidate/1', 'id': 'candidate.' + fingerprint,
                'fingerprint': fingerprint, 'source_token': token, 'rule_id': rule['id'], 'cwe': rule['cwe'],
                'summary': ('可能接收者身份未证明；' if assumed else '') + rule['title'],
                'reason': ('可能接收者身份未证明；' if assumed else '') + rule['reason'],
                'repair': rule['repair'], 'severity': rule['severity'],
                'source': {k: sink[k] for k in ('path', 'bytes', 'sha256')}, 'start': sink['start'], 'end': sink['end'],
                'sink_location': sink, 'input_location': source_location,
                'source_model': {'id': source['model']['id'], 'target': source['target']} if source else None,
                'sink_model': {'id': descriptor['id'], 'target': bound.get('target')},
                'conditions': sorted(set(conditions + bound.get('conditions', []) + (source['conditions'] if source else []) +
                    ['静态模型前提、接收者导入/构造和实际部署条件须复核；未执行项目代码。'])),
                'evidence': {'format': 'native-static-path/v1', 'paths': paths, 'gaps': gaps,
                             'state': 'partial_static' if gaps else 'model_supported_static',
                             'runtime_trace': False, 'security_confirmation': False},
                'classification': 'candidate_only', 'review_required': True,
                'workspace': job.workspace, 'snapshot_id': job.snapshot_id,
                'rule_pack_sha256': catalogue.rule_sha, 'model_pack_sha256': catalogue.model_sha}
            diagnostic('publication', origin=request.origin, function_id=request.caller, context=request.context,
                       node_id=request.site, operation='candidate_published', model_id=descriptor['id'],
                       reason='candidate_only_published', observed=True)
            if len(output) > 10000:
                raise ValueError('RULE_CANDIDATE_LIMIT')
    return sorted(output.values(), key=lambda x: (x['source']['path'], x['start']['offset'], x['rule_id'], x['fingerprint'])), suppressed, sorted(set(incomplete))
