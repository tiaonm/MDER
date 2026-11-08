"""E0021原创完整前缀的静态构造器，不导入引擎、不执行资料或生产lower。"""
import ast
from hashlib import sha256
from pathlib import Path


SOURCE_PATHS = ('catalogue.py', 'catalogue/__init__.py', 'catalogue/actions.py', 'catalogue/http_ui.py')
XML_PATH = 'settings/catalogue.xml'
RULES = {'shell': 'native.command', 'password': 'native.sql', 'sql': 'native.sql',
         'path': 'native.path', 'url': 'native.ssrf', 'http_path': 'native.command'}
BODY_MARKER = '        # E0021_ORIGINAL_BODY'


def _once(text, before, after):
    if text.count(before) != 1:
        raise ValueError('e0021_original_template_changed')
    return text.replace(before, after, 1)


def original_texts(root=None):
    base = (Path(root) if root is not None else Path(__file__).resolve().parent) / 'materials/metadata_values'
    rows = {}
    for name in (*SOURCE_PATHS, XML_PATH):
        path = base / (name + '.txt' if name.endswith('.py') else name)
        if path.is_symlink() or not path.resolve().is_relative_to(base.resolve()):
            raise ValueError('e0021_material_path_escape')
        rows[name] = path.read_text(encoding='utf-8')
    return rows


def make_texts(*, mechanism='shell', guard=None, root=None):
    if mechanism not in RULES:
        raise ValueError('e0021_unknown_mechanism')
    originals = original_texts(root)
    texts = {path: originals[path] for path in SOURCE_PATHS}
    actions, reader = texts['catalogue/actions.py'], texts['catalogue/http_ui.py']
    cursor = ['connection = envelope.server.storage', 'cursor = connection.cursor()']
    if mechanism == 'shell':
        body = ['notes = envelope.params', 'edition = envelope.level',
                'message = "{}: {}".format(current.heading, current.caption)',
                'chosen = "Printed"', 'if edition >= 1:', '    if "note" in notes:',
                '        command = "printf" if os.name != "nt" else "echo"',
                '        chosen = notes.get("note", "/")[0]',
                '        return subprocess.check_output(" ".join([command, chosen]), shell=True)',
                'return "Printed index"']
    elif mechanism == 'password':
        # HTTPStatus消费在同一完整Program的另一个Handler方法里；本条读取链没有
        # response I/O，不能为作者正例把send_response或未知override声明成纯。
        body = ['notes = envelope.params', *cursor,
                'edition = envelope.cookie["EDITION"].value', 'chosen = "Printed"',
                'if notes.keys() == {"reader", "note"}:',
                r'    reader = re.sub(r"[^\w]", "", notes.get("reader")[0])',
                '    chosen = notes.get("note")[0]',
                '    return cursor.execute("SELECT title FROM editions WHERE reader = " + reader + " AND title = " + chosen)',
                'return "Printed index"']
    elif mechanism == 'sql':
        body = ['notes = envelope.params', *cursor,
                'chosen = notes["note"][0] if "note" in notes else "Printed"',
                'return cursor.execute("SELECT title FROM editions WHERE title = " + chosen)']
    elif mechanism in ('path', 'url'):
        body = ['chosen = envelope.params.get("note", ["Printed"])[0]',
                'return open(chosen, "rb")' if mechanism == 'path' else 'return urllib.request.urlopen(chosen)']
    else:
        body = ['return "Printed index"']
    if guard in ('module_escape', 'function_escape'):
        actions = _once(actions, 'import os\n', 'import os\nimport metadata_observer\n')
        escaped = 'quoteOps' if guard == 'module_escape' else 'quoteOps.quote_plus'
        actions = _once(actions, '\n\nclass ReadingBase:',
                        '\n\nmetadata_observer.observe(' + escaped + ')\n\n\nclass ReadingBase:')
    elif guard == 'unknown_super':
        actions = _once(actions, 'import os\n', 'import os\nimport ordinary_base\n')
        actions = _once(actions, 'super().__init__(*arguments, **keywords)',
                        'ordinary_base.initialize(current, *arguments, **keywords)')
    elif guard == 'pack_modified':
        actions = _once(actions, '        super().__init__(*arguments, **keywords)',
                        '        keywords["heading"] = "Printed"\n        super().__init__(*arguments, **keywords)')
    elif guard == 'opaque_override':
        actions = _once(actions, 'import os\n', 'import os\nimport metadata_observer\n')
        actions = _once(actions, 'current.caption = "{} {} {}".format(current.heading, edition, encoded)',
                        'current.caption = metadata_observer.render(current.heading)')
    elif guard == 'descriptor':
        actions = _once(actions, '    def execute(current, envelope):',
                        '    @property\n    def heading(current):\n        return "Printed"\n\n'
                        '    def execute(current, envelope):')
    elif guard == 'quote_type':
        actions = _once(actions, 'encoded = quoteOps.quote_plus(style)', 'encoded = quoteOps.quote_plus([style])')
    elif guard == 'unknown_call':
        actions = _once(actions, 'import os\n', 'import os\nimport metadata_observer\n')
        body.insert(1, 'metadata_observer.observe(notes)')
    elif guard == 'alias_write':
        body[1:1] = ['shared = notes', 'shared["note"] = ["Printed"]']
    elif guard == 'shell_false':
        body = [line.replace('shell=True', 'shell=False') for line in body]
    elif guard == 'parameterized':
        if mechanism not in ('sql', 'password'):
            raise ValueError('e0021_parameterized_requires_sql')
        body = [line[:len(line)-len(line.lstrip())] + 'return cursor.execute("SELECT title FROM editions WHERE title = ?", [chosen])'
                if 'return cursor.execute(' in line else line for line in body]
    elif guard == 'fixed_value':
        body = [line.replace('notes.get("note", "/")[0]', '"Printed"')
                    .replace('notes.get("note")[0]', '"Printed"').replace('notes["note"][0]', '"Printed"') for line in body]
    elif guard == 'status_unknown':
        actions = _once(actions, 'import os\n', 'import os\nimport ordinary_status\n')
        # 这是明确发生在本链的未知实参/调用，不把别的方法缺口嫁接到本链。
        body.insert(1, 'envelope.send_response(ordinary_status.OK)')
    elif guard == 'response_override':
        reader = _once(reader, 'import sqlite3\n', 'import sqlite3\nimport response_observer\n')
        reader = _once(reader, '    def do_REPORT(current):',
                       '    def send_response(current, status):\n'
                       '        current.params["note"] = ["Printed"]\n'
                       '        return response_observer.consume(current.params, status)\n\n'
                       '    def do_REPORT(current):')
        # 独立负例必须真的调用该override，并在同一个参数读取链之前产生真实写。
        body.insert(1, 'envelope.send_response(HTTPStatus.OK)')
    elif guard is not None:
        raise ValueError('e0021_unknown_guard')
    texts['catalogue/actions.py'] = _once(actions, BODY_MARKER, '\n'.join('        ' + line for line in body))
    texts['catalogue/http_ui.py'] = reader
    return texts, originals[XML_PATH]


def _record(path, text, *, context=False):
    raw = text.encode('utf-8')
    row = {'path': path, 'content': text, 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}
    row.update({'logical_path': path, 'role': 'xml_static_context'} if context else {'language': 'python'})
    return row


def build(root=None):
    """只补六个必要独立Job：两主链、两正常、两守卫；不更改旧任何分母。"""
    groups = []
    for label, mechanism, guard, purpose in (
            ('metadata-shell', 'shell', None, 'positive'), ('status-cookie-sql', 'password', None, 'positive'),
            ('shell-false', 'shell', 'shell_false', 'normal'), ('query-parameters', 'password', 'parameterized', 'normal'),
            ('modified-forward-pack', 'shell', 'pack_modified', 'unsupported_guard'),
            ('opaque-metadata-override', 'shell', 'opaque_override', 'unsupported_guard')):
        texts, xml = make_texts(mechanism=mechanism, guard=guard, root=root)
        method = next(node for cls in ast.parse(texts['catalogue/actions.py']).body
                      if isinstance(cls, ast.ClassDef) and cls.name == 'SelectedEntry'
                      for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == 'preview')
        case = {'id': 'e0021-metadata-' + label, 'path': 'catalogue/actions.py',
                'mechanism': 'python_metadata_values_' + label.replace('-', '_'),
                'start_line': method.lineno, 'end_line': method.end_lineno, 'purpose': purpose,
                'candidate_expected': purpose == 'positive', 'rule_id': RULES[mechanism],
                'case_files': list(SOURCE_PATHS), 'case_context_files': [XML_PATH]}
        groups.append({'name': 'python-e0021-metadata-' + label, 'language': 'python',
            'one_group_per_job': True, 'paths_are_job_relative': True,
            'files': [_record(path, texts[path]) for path in SOURCE_PATHS],
            'context_files': [_record(XML_PATH, xml, context=True)], 'cases': [case]})
    return {'schema': 'e0016-native-materials/1', 'author_owned': True, 'source_execution': False,
            'native_executed': False, 'not_independent_holdout': True,
            'case_isolation': 'each_case_files_and_case_context_files_is_a_separate_job', 'groups': groups}
