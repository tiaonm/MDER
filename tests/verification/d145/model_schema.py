"""D145模型资料纯静态门：沿D140 case语义预检，不执行源码或产生分析预期。"""
from copy import deepcopy
import hashlib
from pathlib import PurePosixPath
import re

RULES = frozenset(('native.command', 'native.path', 'native.sql', 'native.ssrf'))
PURPOSES = frozenset(('positive', 'normal', 'unsupported_guard'))


def require(value, code):
    if not value:
        raise ValueError('D145_MODEL_SCHEMA_' + code)


def relative(value):
    require(type(value) is str and bool(value) and ':' not in value and '\\' not in value
            and not value.startswith('/') and PurePosixPath(value).as_posix() == value
            and all(part not in ('', '.', '..') and part.rstrip(' .') == part for part in value.split('/')), 'PATH')
    return value


def _names(rows, label):
    require(type(rows) is list, label + '_LIST')
    names, folded = {}, set()
    for row in rows:
        require(type(row) is dict, label + '_ROW')
        path = relative(row.get('path'))
        require(path.casefold() not in folded, label + '_DUPLICATE')
        names[path] = row; folded.add(path.casefold())
    return names


def _selection(value, known, code, *, required=False):
    require(type(value) is list and (not required or bool(value))
            and all(type(item) is str for item in value) and len(value) == len(set(value))
            and set(value) <= set(known), code)
    return value


def isolate_context(project, case):
    """资料ID只用于查目录；每例独立映射到真实Job路径，同组变体绝不混入一次执行。"""
    catalogue = _names(project.get('context_files', project.get('auxiliary_files', [])), 'CONTEXT')
    selected = _selection(case.get('case_context_files', []), catalogue, 'CASE_CONTEXT_FILES')
    sources = {row['path'].casefold() for row in project['files']}
    result, seen = [], set()
    for identity in selected:
        row = deepcopy(catalogue[identity]); logical = relative(row.pop('logical_path', identity))
        require(logical.lower().endswith('.xml'), 'CONTEXT_LOGICAL_XML')
        require(logical.casefold() not in seen and logical.casefold() not in sources, 'CONTEXT_LOGICAL_COLLISION')
        # role属于真正sidecar，不进入支持源码或伪造语言字段。
        row.pop('role', None); row['path'] = logical
        result.append(row); seen.add(logical.casefold())
    return sorted(result, key=lambda row: row['path'])


def validate_group(project, *, case_key='model_cases', context_key='auxiliary_files', identities=None):
    """候选有无/API目标等判断仍交原谓词；这里只提前拒绝原谓词已拒绝的坏输入。"""
    require(type(project) is dict and type(project.get('name')) is str and bool(project['name'].strip()), 'GROUP_NAME')
    sources = _names(project.get('files'), 'SOURCE')
    require(bool(sources) and len(sources) <= 64, 'SOURCE_COUNT')
    contexts = _names(project.get(context_key, []), 'CONTEXT')
    require(len(contexts) <= 16 and not {path.casefold() for path in contexts} & {path.casefold() for path in sources}, 'CONTEXT_ID_COLLISION')
    cases = project.get(case_key); require(type(cases) is list and bool(cases), 'CASES')
    identities = identities if identities is not None else set()
    context_project = {**project, 'context_files': list(contexts.values())}
    for case in cases:
        require(type(case) is dict and type(case.get('id')) is str and bool(case['id'].strip()) and case['id'] not in identities, 'CASE_ID')
        require(type(case.get('candidate_expected')) is bool, 'CASE_BOOL')
        require(type(case.get('purpose')) is str and case['purpose'] in PURPOSES and case['candidate_expected'] is (case['purpose'] == 'positive'), 'CASE_PURPOSE')
        require(type(case.get('rule_id')) is str and case['rule_id'] in RULES and type(case.get('mechanism')) is str and bool(case['mechanism'].strip()), 'CASE_RULE')
        require(type(case.get('path')) is str and case['path'] in sources, 'CASE_PATH')
        require(type(case.get('start_line')) is int and type(case.get('end_line')) is int
                and 1 <= case['start_line'] <= case['end_line'], 'CASE_RANGE')
        selected = _selection(case.get('case_files'), sources, 'CASE_FILES', required=True)
        require(case['path'] in selected, 'CASE_PRIMARY_SOURCE')
        required, forbidden = case.get('requires_model_target'), case.get('forbidden_model_target')
        require(not (required is not None and forbidden is not None)
                and all(value is None or (type(value) is str and bool(value.strip())) for value in (required, forbidden)), 'CASE_TARGETS')
        _selection(case.get('case_context_files', []), contexts, 'CASE_CONTEXT_FILES')
        isolate_context(context_project, case)
        identities.add(case['id'])
    return len(cases)


def validate_model_scope(scope):
    """消费已保存的冻结source_ref；不改变标签、旧组源码集合或旧可能关系谓词。"""
    require(type(scope) is dict, 'SCOPE')
    projects = scope.get('projects'); require(type(projects) is list and bool(projects), 'GROUPS')
    identities, names, total = set(), set(), 0
    for project in projects:
        name = project.get('name') if type(project) is dict else None
        require(type(name) is str and name.casefold() not in names, 'GROUP_NAME')
        names.add(name.casefold())
        total += validate_group(project, context_key='context_files' if 'context_files' in project else 'auxiliary_files', identities=identities)
    require(type(scope.get('expected_case_count')) is int and scope['expected_case_count'] == total, 'CASE_COUNT')
    return scope


def validate_material(material):
    """写入准备目录前验证E新作者格式与所有字节；绝不修补或推断错误的布尔/范围。"""
    require(type(material) is dict and material.get('schema') == 'e0016-native-materials/1', 'MATERIAL_SCHEMA')
    require(material.get('source_execution') is False and material.get('native_executed') is False
            and material.get('not_independent_holdout') is True, 'MATERIAL_PURPOSE')
    groups = material.get('groups'); require(type(groups) is list and bool(groups), 'GROUPS')
    names, identities = set(), set()
    for group in groups:
        require(type(group) is dict and type(group.get('name')) is str and re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{0,79}', group['name'])
                and group['name'].casefold() not in names, 'GROUP_NAME')
        names.add(group['name'].casefold())
        validate_group(group, case_key='cases', context_key='context_files', identities=identities)
        for rows, context in ((group['files'], False), (group.get('context_files', []), True)):
            for row in rows:
                require(type(row.get('content')) is str and type(row.get('bytes')) is int, 'CONTENT_TYPE')
                body = row['content'].encode('utf-8', errors='strict')
                require(len(body) == row['bytes'] and type(row.get('sha256')) is str
                        and hashlib.sha256(body).hexdigest() == row['sha256'], 'CONTENT_IDENTITY')
                if context:
                    require(set(row) == {'path', 'logical_path', 'role', 'content', 'bytes', 'sha256'}
                            and row['role'] == 'xml_static_context' and relative(row['logical_path']).lower().endswith('.xml')
                            and len(body) <= 262144, 'CONTEXT_FIELDS')
                    require('<!DOCTYPE' not in row['content'].upper() and '<!ENTITY' not in row['content'].upper(), 'CONTEXT_DTD_ENTITY')
                else:
                    path = row['path']; language = 'python' if path.lower().endswith('.py') else 'javascript' if path.lower().endswith(('.js', '.mjs', '.cjs')) else None
                    require(language is not None and row.get('language') == language and len(body) <= 2 * 1024**2, 'SOURCE_LANGUAGE')
        require(sum(row['bytes'] for row in group['files']) <= 1024**2
                and sum(row['bytes'] for row in group.get('context_files', [])) <= 1024**2, 'GROUP_BYTES')
    return material
