"""纯静态原创参数载体资料构造器，不导入引擎、执行资料或调用生产lower。"""
import ast
from hashlib import sha256
from pathlib import Path


SOURCE_PATHS = ('journal.py', 'journal/__init__.py', 'journal/entries.py', 'journal/reader.py')
XML_PATH = 'settings/reading.xml'
RULES = {'shell': 'native.command', 'path': 'native.path',
         'url': 'native.ssrf', 'sql': 'native.sql'}
BODY_MARKER = '        # E0019_ORIGINAL_BODY'


def _once(text, before, after):
    """素材版本变化时显式失败，不能静默漏掉正常对照或写失效行为。"""
    if text.count(before) != 1:
        raise ValueError('e0019_original_carrier_template_changed')
    return text.replace(before, after, 1)


def original_texts(root=None):
    base = (Path(root) if root is not None else Path(__file__).resolve().parent) / 'materials' / 'parameter_carriers'
    texts = {}
    for logical in (*SOURCE_PATHS, XML_PATH):
        physical = base / (logical + '.txt' if logical.endswith('.py') else logical)
        if physical.is_symlink() or not physical.resolve().is_relative_to(base.resolve()):
            raise ValueError('e0019_original_material_path_escape')
        texts[logical] = physical.read_text(encoding='utf-8')
    return texts


def make_texts(*, mechanism='path', access='list', guard=None, root=None):
    """只构造原创文本，细粒度作者检查与原生材料共享同一个静态前像。

    request.get的missing分支不能凭默认值长度抹掉present分支；fixed_query才是
    无请求来源的正常对照。headers/get同名等资料仅检查新专用能力不越界。
    """
    if mechanism not in RULES:
        raise ValueError('e0019_original_mechanism_unknown')
    originals = original_texts(root)
    texts = {name: originals[name] for name in SOURCE_PATHS}
    expressions = {
        'string': 'envelope.params.get("note", "/")[0]',
        'list': 'envelope.params.get("note", ["/"])[0]',
        'none': 'envelope.params.get("note")[0]',
        'direct': 'envelope.params["note"][0]',
    }
    if access not in expressions:
        raise ValueError('e0019_original_access_unknown')
    selected, prelude = expressions[access], []
    extra_class = ''
    reader = texts['journal/reader.py']
    if guard == 'unknown_get':
        selected = 'ordinary.get("note", ["/"])[0]'
    elif guard == 'headers_get':
        selected = 'envelope.headers.get("note", "/")[0]'
    elif guard == 'same_named_get':
        extra_class = '''class PlainNotes:
    def get(current, key, fallback):
        return ["Printed note"]


'''
        selected = 'PlainNotes().get("note", ["/"])[0]'
    elif guard == 'shadow_parameter':
        # 同一方法的请求参数重新赋值后不能保留旧请求能力。
        prelude = ['envelope = {}']
    elif guard == 'reassigned_local':
        prelude = ['notes = envelope.params', 'notes = {}']
        selected = 'notes.get("note", ["/"])[0]'
    elif guard == 'plain_alias':
        prelude = ['notes = envelope.params']
        selected = 'notes.get("note", ["/"])[0]'
    elif guard == 'alias_write':
        prelude = ['notes = envelope.params', 'shared = notes', 'shared["note"] = ["Printed note"]']
        selected = 'notes.get("note", ["/"])[0]'
    elif guard == 'reread_after_escape':
        # 同一实际参数字段在不同Origin重读，不能绕过前次载体的未知逃逸。
        texts['journal/entries.py'] = _once(texts['journal/entries.py'], 'import os.path\n',
                                           'import os.path\nimport note_observer\n')
        prelude = ['first = envelope.params', 'note_observer.observe(first)', 'second = envelope.params']
        selected = 'second.get("note", ["/"])[0]'
    elif guard == 'non_integer_index':
        selected = 'envelope.params.get("note", ["/"])["first"]'
    elif guard == 'repeated_index':
        selected = 'envelope.params.get("note", ["/"])[0][0]'
    elif guard == 'literal_oob':
        prelude = ['printed = ["Printed note"]']
        selected = 'printed[7]'
    elif guard == 'keyword_get':
        selected = 'envelope.params.get("note", default=["/"])[0]'
    elif guard == 'fixed_query':
        reader = _once(reader, 'parse_qs(parsed.query)', 'parse_qs("title=Printed")')
    elif guard == 'pairs_not_mapping':
        reader = _once(reader, 'from urllib.parse import urlparse, parse_qs',
                       'from urllib.parse import urlparse, parse_qsl')
        reader = _once(reader, 'parse_qs(parsed.query)', 'parse_qsl(parsed.query)')
    elif guard not in (None, 'fixed_destination'):
        raise ValueError('e0019_original_guard_unknown')
    body = [*prelude, 'chosen = ' + selected]
    if guard == 'fixed_destination':
        body.append('chosen = "Printed reading note"')
    if mechanism == 'path':
        body.append('return open(os.path.abspath(chosen), "rb")')
    elif mechanism == 'url':
        body.append('return urllib.request.urlopen(chosen)')
    elif mechanism == 'sql':
        body += ['database = sqlite3.connect(":memory:")', 'cursor = database.cursor()',
                 'return cursor.execute("SELECT title FROM notes WHERE title = " + chosen)']
    else:
        body += ['parts = ["printf", chosen]',
                 'return subprocess.check_output(" ".join(parts), shell=True)']
    texts['journal/entries.py'] = _once(texts['journal/entries.py'], BODY_MARKER,
                                       '\n'.join('        ' + line for line in body))
    if extra_class:
        texts['journal/entries.py'] = _once(texts['journal/entries.py'], 'class ReadingAction:',
                                           extra_class + 'class ReadingAction:')
    texts['journal/reader.py'] = reader
    return texts, originals[XML_PATH]


def _record(path, content, *, context=False):
    raw = content.encode('utf-8')
    row = {'path': path, 'content': content, 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}
    row.update({'logical_path': path, 'role': 'xml_static_context'} if context else {'language': 'python'})
    return row


def _span(text, *, whole_method=False):
    """只解析原创资料的安全AST定位作者sink，不执行模块或生产lower。"""
    cls = next(node for node in ast.parse(text).body if isinstance(node, ast.ClassDef) and node.name == 'SelectedEntry')
    method = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == 'preview')
    if whole_method:
        return method.lineno, method.end_lineno
    returned = next(node for node in method.body if isinstance(node, ast.Return))
    return returned.lineno, returned.end_lineno


def build_groups(root=None):
    """十个独立Job：五正例、两正常对照、三未闭合边界，不是独立泛化成绩。"""
    modes = (('shell-list', 'shell', 'list', None, 'positive'),
             ('file-string-default', 'path', 'string', None, 'positive'),
             ('url-optional-none', 'url', 'none', None, 'positive'),
             ('sql-list', 'sql', 'list', None, 'positive'),
             ('sql-direct-index-control', 'sql', 'direct', None, 'positive'),
             ('fixed-destination', 'path', 'list', 'fixed_destination', 'normal'),
             ('missing-key-fixed-query', 'path', 'list', 'fixed_query', 'normal'),
             ('unknown-get', 'path', 'list', 'unknown_get', 'unsupported_guard'),
             ('alias-container-write', 'path', 'list', 'alias_write', 'unsupported_guard'),
             ('non-integer-index', 'path', 'list', 'non_integer_index', 'unsupported_guard'))
    groups = []
    for label, mechanism, access, guard, purpose in modes:
        texts, xml = make_texts(mechanism=mechanism, access=access, guard=guard, root=root)
        start, end = _span(texts['journal/entries.py'], whole_method=purpose == 'unsupported_guard')
        case = {'id': 'e0019-carrier-' + label, 'path': 'journal/entries.py',
                'mechanism': 'python_parameter_carrier_' + label.replace('-', '_'),
                'start_line': start, 'end_line': end, 'purpose': purpose,
                'candidate_expected': purpose == 'positive', 'rule_id': RULES[mechanism],
                'case_files': list(SOURCE_PATHS), 'case_context_files': [XML_PATH]}
        groups.append({'name': 'python-e0019-carrier-' + label, 'language': 'python',
                       'one_group_per_job': True, 'paths_are_job_relative': True,
                       'files': [_record(path, texts[path]) for path in SOURCE_PATHS],
                       'context_files': [_record(XML_PATH, xml, context=True)], 'cases': [case]})
    return groups


def build(root=None):
    return {'schema': 'e0016-native-materials/1', 'author_owned': True,
            'source_execution': False, 'native_executed': False, 'not_independent_holdout': True,
            'case_isolation': 'each_case_files_and_case_context_files_is_a_separate_job',
            'groups': build_groups(root)}
