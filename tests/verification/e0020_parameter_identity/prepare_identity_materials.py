"""纯静态原创参数身份资料；不导入引擎、不运行源或生产lower。"""
import ast
from hashlib import sha256
from pathlib import Path


SOURCE_PATHS = ('folio.py', 'folio/__init__.py', 'folio/entries.py', 'folio/reader.py')
XML_PATH = 'settings/folio.xml'
RULES = {'sql': 'native.sql', 'password': 'native.sql', 'shell': 'native.command',
         'path': 'native.path', 'url': 'native.ssrf', 'http_path': 'native.command'}
BODY_MARKER = '        # E0020_ORIGINAL_BODY'


def _once(text, before, after):
    if text.count(before) != 1:
        raise ValueError('e0020_original_prefix_template_changed')
    return text.replace(before, after, 1)


def original_texts(root=None):
    base = (Path(root) if root is not None else Path(__file__).resolve().parent) / 'materials/identity_prefixes'
    result = {}
    for logical in (*SOURCE_PATHS, XML_PATH):
        path = base / (logical + '.txt' if logical.endswith('.py') else logical)
        if path.is_symlink() or not path.resolve().is_relative_to(base.resolve()):
            raise ValueError('e0020_material_path_escape')
        result[logical] = path.read_text(encoding='utf-8')
    return result


def make_texts(*, mechanism='sql', variant='combined', guard=None, root=None):
    """真实求值次序以原创良性变量/文本表达，不按项目名、原行号或摘要特判。

    cursor-only与membership-only隔离身份读取和内建运算；combined同时要求二者。
    cookie读取使用准确SimpleCookie，不以普通对象替代已支持标准库的声明。
    """
    if mechanism not in RULES:
        raise ValueError('e0020_unknown_mechanism')
    source = original_texts(root)
    texts = {path: source[path] for path in SOURCE_PATHS}
    reader, entries = texts['folio/reader.py'], texts['folio/entries.py']
    notes = 'notes = envelope.params'
    cursor = ['connection = envelope.server.storage', 'cursor = connection.cursor()']
    sql = 'return cursor.execute("SELECT title FROM editions WHERE title = " + chosen)'
    if mechanism == 'sql':
        if variant == 'cursor_only':
            body = [notes, *cursor, 'chosen = notes["note"][0]', sql]
        elif variant == 'membership_only':
            body = [notes, 'chosen = notes["note"][0] if "note" in notes else "Printed"',
                    'connection = sqlite3.connect(":memory:")', 'cursor = connection.cursor()', sql]
        elif variant in ('combined', 'not_in'):
            expression = ('notes["note"][0] if "note" in notes else "Printed"' if variant == 'combined'
                          else '"Printed" if "note" not in notes else notes["note"][0]')
            body = [notes, *cursor, 'chosen = ' + expression, sql]
        else:
            raise ValueError('e0020_unknown_sql_variant')
    elif mechanism == 'password':
        body = [notes, *cursor, 'edition = envelope.cookie["EDITION"].value',
                'chosen = "Printed"', 'if notes.keys() == {"reader", "note"}:',
                '    reader = re.sub(r"[^a-zA-Z]", "", notes.get("reader")[0])',
                '    chosen = notes.get("note")[0]',
                '    return cursor.execute("SELECT title FROM editions WHERE reader = " + reader + " AND title = " + chosen)',
                'return "Printed index"']
    elif mechanism == 'shell':
        body = [notes, 'edition = envelope.level', 'message = "Edition {}".format(edition)',
                'heading = current.heading', 'message = "{}: {}".format(message, heading)',
                'chosen = "Printed"', 'if edition >= 1:', '    if "note" in notes:',
                '        command = "printf" if edition == 3 else "echo"',
                '        chosen = notes.get("note", "/")[0]',
                '        return subprocess.check_output(" ".join([command, chosen]), shell=True)',
                'return "Printed index"']
    elif mechanism in ('path', 'url'):
        body = ['chosen = envelope.params.get("note", ["Printed"])[0]',
                'return open(chosen, "rb")' if mechanism == 'path' else 'return urllib.request.urlopen(chosen)']
    else:
        if guard == 'forwarded_http_path':
            body = ['return subprocess.check_output(envelope.path, shell=True)']
        else:
            # HTTP path来源只在正式do_入口登记；不能借下游普通方法伪造已批准角色。
            body = ['return "Printed index"']
            reader = _once(reader, 'import sqlite3\n', 'import sqlite3\nimport subprocess\n')
            reader = _once(reader, '\n\nserver = FolioServer(',
                '\n    def do_REPORT(current):\n'
                '        return subprocess.check_output(current.path, shell=True)\n\n\nserver = FolioServer(')

    if guard == 'unknown_call':
        entries = _once(entries, 'import os\n', 'import os\nimport note_observer\n')
        body.insert(1 if body[0] == notes else 0, 'note_observer.observe(notes)' if body[0] == notes
                    else 'note_observer.observe(envelope)')
    elif guard == 'unknown_receiver':
        entries = _once(entries, 'import os\n', 'import os\nimport ordinary_envelope\n')
        body = [line.replace('notes = envelope.params', 'notes = ordinary_envelope.params') for line in body]
    elif guard == 'alias_write':
        if body[0] != notes:
            raise ValueError('e0020_alias_guard_requires_local_carrier')
        body[1:1] = ['shared = notes', 'shared["note"] = ["Printed"]']
    elif guard == 'plain_hook':
        reader = _once(reader, '    level = 3\n',
            '    level = 3\n\n    def __getattribute__(current, name):\n        return "Printed"\n')
    elif guard == 'descriptor':
        reader = _once(reader, '    level = 3\n',
            '    @property\n    def level(current):\n        return 3\n')
    elif guard == 'plain_cookie':
        reader = _once(reader, 'current.cookie = SimpleCookie()',
                       'current.cookie = {"EDITION": {"value": "Printed"}}')
    elif guard == 'parameterized':
        if mechanism != 'sql':
            raise ValueError('e0020_parameterized_requires_sql')
        body[-1] = 'return cursor.execute("SELECT title FROM editions WHERE title = ?", [chosen])'
    elif guard == 'shell_false':
        body = [line.replace('shell=True', 'shell=False') for line in body]
    elif guard == 'fixed_value':
        body = [line.replace('notes.get("note", "/")[0]', '"Printed"')
                .replace('notes.get("note")[0]', '"Printed"')
                .replace('notes["note"][0]', '"Printed"') for line in body]
    elif guard == 'forwarded_http_path':
        if mechanism != 'http_path':
            raise ValueError('e0020_forwarded_http_guard_requires_path_control')
    elif guard in ('xml_metadata', 'xml_unknown_argument'):
        if mechanism != 'shell':
            raise ValueError('e0020_xml_metadata_requires_shell_prefix')
        entries = _once(entries, '    heading = "Reading index"\n',
            '    def __init__(current, heading, caption=None):\n'
            '        current.heading = heading\n'
            '        current.caption = caption\n')
        # 构造参数来自已批准XML的实际findtext，caption故意不出现在XML中。
        # 即使heading当前存在，也须保str|null保证，不把正文标签当类型真值。
        reader = _once(reader, 'selected = getattr(folio.entries, row.findtext("class"))()',
            'selected = getattr(folio.entries, row.findtext("class"))('
            'heading=row.findtext("heading"), caption=row.findtext("caption"))')
        body = [line for line in body if line != 'heading = current.heading']
        body = [line.replace('message = "{}: {}".format(message, heading)',
                             'message = "{} {}".format(current.heading, current.caption)') for line in body]
        if guard == 'xml_unknown_argument':
            reader = _once(reader, 'import sqlite3\n', 'import sqlite3\nimport folio_metadata\n')
            reader = _once(reader, 'heading=row.findtext("heading")', 'heading=folio_metadata.heading()')
    elif guard in ('cli_scalar', 'cli_str'):
        reader = _once(reader, 'import sqlite3\n', 'import sqlite3\nimport argparse\n')
        reader = _once(reader, 'server = FolioServer(("localhost", 0), FolioHandler)',
            'parser = argparse.ArgumentParser()\n'
            'parser.add_argument("--level", type=int, choices=(1, 2, 3), default=3)\n'
            'options = parser.parse_args()\n'
            'server = FolioServer(("localhost", 0), FolioHandler)\n'
            'server.RequestHandlerClass.level = options.level')
        # 不保留class literal替代CLI事实；未有准确fact时该变体必须暴露精度缺口。
        reader = _once(reader, '    level = 3\n', '')
        if guard == 'cli_str':
            reader = _once(reader, 'type=int, choices=(1, 2, 3), default=3',
                           'type=str, choices=("1", "2", "3"), default="3"')
    elif guard is not None:
        raise ValueError('e0020_unknown_guard')

    texts['folio/entries.py'] = _once(entries, BODY_MARKER, '\n'.join('        ' + line for line in body))
    texts['folio/reader.py'] = reader
    return texts, source[XML_PATH]


def _record(path, text, *, context=False):
    raw = text.encode('utf-8')
    row = {'path': path, 'content': text, 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}
    row.update({'logical_path': path, 'role': 'xml_static_context'} if context else {'language': 'python'})
    return row


def build_groups(root=None):
    """适量九组新资料，原native25及其预期完全不变；每组就是一个独立Job。"""
    modes = [('sql-cursor-prefix', 'sql', 'cursor_only', None, 'positive'),
             ('sql-membership-prefix', 'sql', 'membership_only', None, 'positive'),
             ('sql-combined-prefix', 'sql', 'combined', None, 'positive'),
             ('shell-scalar-prefix', 'shell', 'combined', None, 'positive'),
             ('password-cookie-prefix', 'password', 'combined', None, 'positive'),
             ('sql-parameterized', 'sql', 'combined', 'parameterized', 'normal'),
             ('shell-false', 'shell', 'combined', 'shell_false', 'normal'),
             ('unknown-carrier-escape', 'sql', 'combined', 'unknown_call', 'unsupported_guard'),
             ('alias-container-write', 'sql', 'combined', 'alias_write', 'unsupported_guard')]
    groups = []
    for label, mechanism, variant, guard, purpose in modes:
        texts, xml = make_texts(mechanism=mechanism, variant=variant, guard=guard, root=root)
        cls = next(node for node in ast.parse(texts['folio/entries.py']).body
                   if isinstance(node, ast.ClassDef) and node.name == 'SelectedEntry')
        method = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == 'preview')
        case = {'id': 'e0020-identity-' + label, 'path': 'folio/entries.py',
                'mechanism': 'python_parameter_identity_' + label.replace('-', '_'),
                'start_line': method.lineno, 'end_line': method.end_lineno, 'purpose': purpose,
                'candidate_expected': purpose == 'positive', 'rule_id': RULES[mechanism],
                'case_files': list(SOURCE_PATHS), 'case_context_files': [XML_PATH]}
        groups.append({'name': 'python-e0020-identity-' + label, 'language': 'python',
                       'one_group_per_job': True, 'paths_are_job_relative': True,
                       'files': [_record(path, texts[path]) for path in SOURCE_PATHS],
                       'context_files': [_record(XML_PATH, xml, context=True)], 'cases': [case]})
    return groups


def build(root=None):
    return {'schema': 'e0016-native-materials/1', 'author_owned': True, 'source_execution': False,
            'native_executed': False, 'not_independent_holdout': True,
            'case_isolation': 'each_case_files_and_case_context_files_is_a_separate_job',
            'groups': build_groups(root)}
