"""D127仅修订跨文件实参证据判定；其余D126冻结判据与旧失败原件保持原样。"""
from __future__ import annotations

import ast
from hashlib import sha256
import re

from verification.d126.native import grade_strict as original_grade_strict

VERSION = 'd127-cross-file-grading/0.1.0'


def _files(case):
    files = {}
    for row in case['files']:
        if type(row) is not dict or type(row.get('path')) is not str or type(row.get('text')) is not str:
            raise ValueError('source_material_missing')
        path = row['path']
        if path in files or path.casefold() in {p.casefold() for p in files}:
            raise ValueError('source_material_duplicate')
        raw = row['text'].encode('utf8')
        files[path] = (raw, sha256(raw).hexdigest())
    return files


def _span(span, files, analysis):
    """坐标、原字节和作用域一起核；纯工程负例不能靠伪造位置或同名文件补证据。"""
    if type(span) is not dict or span.get('path') not in files:
        raise ValueError('span_source_missing')
    path = span['path']; raw, digest = files[path]
    if (span.get('schema') != 'se.source_span/1' or span.get('protocol_version') != '1.0.0-rc1'
            or span.get('file_sha256') != digest
            or any(span.get(dst) != analysis.get(src) for dst, src in
                   (('workspace_id', 'workspace'), ('project_id', 'project_id'), ('snapshot_id', 'snapshot_id')))):
        raise ValueError('span_identity_changed')
    start, end = span.get('start_byte'), span.get('end_byte')
    if type(start) is not int or type(end) is not int or not 0 <= start < end <= len(raw):
        raise ValueError('span_byte_range')
    for prefix, offset in (('start', start), ('end', end)):
        line = raw[:offset].count(b'\n') + 1
        column = offset - (raw.rfind(b'\n', 0, offset) + 1)
        if (type(span.get(prefix + '_line')) is not int or span[prefix + '_line'] != line
                or type(span.get(prefix + '_column_byte')) is not int or span[prefix + '_column_byte'] != column):
            raise ValueError('span_line_or_column')
    return path, start, end


def _location(value, files, analysis):
    if type(value) is not dict:
        raise ValueError('location_missing')
    path, start, end = _span(value.get('span'), files, analysis)
    raw, digest = files[path]
    if value.get('path') != path or value.get('sha256') != digest or value.get('bytes') != len(raw):
        raise ValueError('location_source_changed')
    for prefix, offset in (('start', start), ('end', end)):
        point = value.get(prefix)
        span = value['span']
        if (type(point) is not dict or any(type(point.get(k)) is not int for k in ('offset', 'line', 'col'))
                or point.get('offset') != offset
                or point.get('line') != span[prefix + '_line']
                or point.get('col') != span[prefix + '_column_byte'] + 1):
            raise ValueError('location_point_changed')
    return path, start, end


def _inside(outer, inner):
    return outer[0] == inner[0] and outer[1] <= inner[1] < inner[2] <= outer[2]


def _parameter_declaration(fn, parameter, files, analysis, language):
    """只验冻结用例的实际参数声明，不因witness写parameter就信任任意同名位置。"""
    scope = _span(fn.get('span'), files, analysis)
    if not _inside(scope, parameter):
        return False
    path, start, end = parameter; raw = files[path][0]
    token = raw[start:end]
    if not re.fullmatch(rb'[A-Za-z_$][A-Za-z0-9_$]*', token):
        return False
    if language == 'python':
        # ast只被动读取资料，不import、compile或执行目标；UTF-8列偏移仍与原字节复核。
        tree = ast.parse(raw.decode('utf8'))
        lines = raw.splitlines(keepends=True)
        offsets = [0]
        for line in lines: offsets.append(offsets[-1] + len(line))
        for node in ast.walk(tree):
            if (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == fn.get('name')
                    and node.lineno == fn['span']['start_line']):
                args = (*node.args.posonlyargs, *node.args.args, *node.args.kwonlyargs,
                        *((node.args.vararg,) if node.args.vararg else ()),
                        *((node.args.kwarg,) if node.args.kwarg else ()))
                if any((offsets[arg.lineno - 1] + arg.col_offset,
                        offsets[arg.end_lineno - 1] + arg.end_col_offset) == (start, end) for arg in args):
                    return True
        return False
    # 本次JS冻结helper是简单具名function；不把此有界校验宣传成通用JS解析器。
    name = fn.get('name')
    if type(name) is not str or not re.fullmatch(r'[A-Za-z_$][A-Za-z0-9_$]*', name): return False
    declaration = raw[scope[1]:scope[2]]
    head = re.match(rb'(?:async\s+)?function\s+' + re.escape(name.encode()) + rb'\s*\(([^()]*)\)', declaration)
    if head is None: return False
    parameter_text = head.group(1)
    if not re.fullmatch(rb'\s*[A-Za-z_$][A-Za-z0-9_$]*(?:\s*,\s*[A-Za-z_$][A-Za-z0-9_$]*)*\s*', parameter_text):
        return False
    base = scope[1] + head.start(1)
    return any((base + match.start(), base + match.end()) == (start, end)
               for match in re.finditer(rb'[A-Za-z_$][A-Za-z0-9_$]*', parameter_text))


def _candidate_closure(candidate, case, analysis, oracle, files):
    source = _location(candidate.get('input_location'), files, analysis)
    sink = _location(candidate.get('sink_location'), files, analysis)
    source_model = candidate.get('source_model')
    if (type(source_model) is not dict or any(type(source_model.get(k)) is not str or not source_model[k]
            for k in ('id', 'target')) or candidate.get('model_pack_sha256') != analysis.get('model_pack_sha256')):
        raise ValueError('registered_source_model_missing_or_changed')
    expected = oracle['sink']
    if (source[0] == sink[0] or sink[0] != expected['path']
            or candidate['sink_location']['start']['line'] != expected['line']
            or candidate.get('sink_model', {}).get('target') != expected['model_target']):
        raise ValueError('candidate_not_frozen_cross_file_sink')
    if (candidate.get('source', {}).get('path') != sink[0]
            or candidate['source'].get('sha256') != files[sink[0]][1]
            or candidate['source'].get('bytes') != len(files[sink[0]][0])
            or candidate.get('start') != candidate['sink_location']['start']
            or candidate.get('end') != candidate['sink_location']['end']):
        raise ValueError('candidate_sink_identity_changed')
    functions = {fn['id']: fn for fn in analysis['functions']}
    if len(functions) != len(analysis['functions']): raise ValueError('duplicate_function')
    calls = analysis['calls']
    if len({call['id'] for call in calls}) != len(calls): raise ValueError('duplicate_call')
    evidence = candidate.get('evidence')
    if (type(evidence) is not dict or evidence.get('format') != 'native-static-path/v1'
            or evidence.get('runtime_trace') is not False or evidence.get('security_confirmation') is not False
            or type(evidence.get('paths')) is not list or not 1 <= len(evidence['paths']) <= 64):
        raise ValueError('candidate_static_evidence_missing')
    # source必须落在同一真实调用的参数中；随机一个跨文件call或summary文本不能补闭包。
    for call in calls:
        targets = call.get('targets')
        if (call.get('cross_file') is not True or call.get('resolution') != 'static_unique'
                or call.get('path') != source[0] or type(targets) is not list or len(targets) != 1): continue
        caller, callee = functions.get(call.get('caller')), functions.get(targets[0])
        if not caller or not callee or caller.get('kind') != 'function' or callee.get('kind') != 'function': continue
        if caller.get('path') != source[0] or callee.get('path') != sink[0]: continue
        call_span = _span(call.get('span'), files, analysis)
        caller_span = _span(caller.get('span'), files, analysis)
        callee_span = _span(callee.get('span'), files, analysis)
        if not (_inside(caller_span, call_span) and _inside(call_span, source) and call_span != source
                and _inside(callee_span, sink)): continue
        # 当前固定正例的调用均以load或helper.load指向具名callee，不能用另一调用的大跨度混入来源。
        quote = files[call_span[0]][0][call_span[1]:call_span[2]]
        name = callee.get('name')
        if type(name) is not str or not re.fullmatch(r'[A-Za-z_$][A-Za-z0-9_$]*', name): continue
        if not re.match(rb'(?:[A-Za-z_$][A-Za-z0-9_$]*\.)*' + re.escape(name.encode()) + rb'\s*\(', quote): continue
        sinks = [item for item in calls if item.get('caller') == callee['id'] and item.get('path') == sink[0]
                 and item.get('resolution') == 'model_bound' and item.get('model_role') == 'sink'
                 and item.get('model_id') == candidate.get('sink_model', {}).get('id')
                 and item.get('target_api') == expected['model_target']
                 and _span(item.get('span'), files, analysis) == sink]
        if len(sinks) != 1: continue
        for path in evidence['paths']:
            if type(path) is not list or not 3 <= len(path) <= 128: continue
            locations = [_location(node.get('location'), files, analysis) for node in path]
            source_at = [i for i, node in enumerate(path) if node.get('operation') == 'rule_source'
                         and locations[i] == source and type(node.get('model_refs')) is list
                         and analysis['model_pack_sha256'] in node['model_refs']]
            for begin in source_at:
                for at in range(begin + 1, len(path) - 1):
                    parameter = locations[at]
                    if (path[at].get('operation') != 'parameter'
                            or not _parameter_declaration(callee, parameter, files, analysis, case['language'])): continue
                    token = files[parameter[0]][0][parameter[1]:parameter[2]]
                    for use in range(at + 1, len(path)):
                        location = locations[use]
                        if (path[use].get('operation') == 'name' and _inside(sink, location)
                                and files[location[0]][0][location[1]:location[2]] == token):
                            return {'candidate_id': candidate['id'], 'source': source, 'call_id': call['id'],
                                    'caller': caller['id'], 'callee': callee['id'], 'sink_call_id': sinks[0]['id'],
                                    'witness_path': evidence['paths'].index(path), 'parameter_span': parameter,
                                    'use_span': location, 'semantics': 'argument_to_callee_parameter'}
    raise ValueError('source_call_parameter_sink_closure_missing')


def grade_strict(case, raw, analysis, oracle):
    """沿旧判定保留所有其他门；只用真实实参闭包替换不适用的summary_refs必要条件。"""
    checks = original_grade_strict(case, raw, analysis, oracle)
    if not oracle['cross_file'] or not case['expected_rules']:
        return checks
    proof, errors = [], []
    try:
        files = _files(case)
        if not raw['observations']: raise ValueError('candidate_missing')
        for candidate in raw['observations']:
            proof.append(_candidate_closure(candidate, case, analysis, oracle, files))
    except (ValueError, KeyError, TypeError, AttributeError, SyntaxError, UnicodeError, IndexError) as exc:
        errors.append(type(exc).__name__ + ':' + str(exc))
    replacements = 0
    for row in checks:
        if row['name'] == 'cross_file_source_and_witness':
            row.update(ok=not errors and len(proof) == len(raw['observations']),
                       details={'validator': VERSION, 'proof': proof, 'errors': errors})
            replacements += 1
    if replacements != 1:
        raise ValueError('original_cross_file_gate_missing_or_duplicate')
    return checks
