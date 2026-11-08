"""E0018原创名称身份资料的纯静态封装；本文件不自行执行任何工作。

只读本轮namespace_collision资料，生成八个独立Job的source/context/case记录。
不导入测试或引擎、不lower、不执行资料、不访问目标或独立保留集。
"""
import ast
from hashlib import sha256
from pathlib import Path


SOURCE_PATHS = ('notebook.py', 'notebook/__init__.py',
                'notebook/entries.py', 'notebook/reader.py')
XML_PATH = 'settings/reading.xml'
GUARDS = frozenset(('receiver_escape', 'item_alias_write', 'unknown_receiver', 'module_rebound'))


def _replace_once(text, before, after):
    """素材前像变化时显式失败，不静默漏掉预期的安全边界。"""
    if text.count(before) != 1:
        raise ValueError('e0018_original_collision_template_changed')
    return text.replace(before, after, 1)


def _load_originals(root):
    base = (Path(root) if root is not None else Path(__file__).resolve().parent) / 'materials' / 'namespace_collision'
    original = {}
    # .py.txt避免把静态输入误作可导入测试模块；返回记录使用实际Job逻辑.py路径。
    for logical in (*SOURCE_PATHS, XML_PATH):
        physical = base / (logical + '.txt' if logical.endswith('.py') else logical)
        if physical.is_symlink() or not physical.resolve().is_relative_to(base.resolve()):
            raise ValueError('e0018_original_material_path_escape')
        original[logical] = physical.read_text(encoding='utf-8')
    return original


def _variant(original, mode):
    texts = {name: original[name] for name in SOURCE_PATHS}
    reader, entries = texts['notebook/reader.py'], texts['notebook/entries.py']
    # 负例使用异名模块，隔离旧“任意同名属性必拒”的错误门；否则会形成假通过。
    if mode == 'different_name' or mode in GUARDS:
        if reader.count('notebook.entries') != 2:
            raise ValueError('e0018_original_module_occurrence_changed')
        reader = reader.replace('notebook.entries', 'notebook.catalogue')
        texts.pop('notebook/entries.py')
        texts['notebook/catalogue.py'] = entries
    if mode == 'module_alias':
        reader = _replace_once(reader, 'import notebook.entries\n',
                               'import notebook.entries as specifications\n')
        reader = _replace_once(reader, 'getattr(notebook.entries,', 'getattr(specifications,')
    elif mode == 'fixed_destination':
        texts['notebook/entries.py'] = _replace_once(entries, 'open(envelope.params["note"][0])',
                                                   'open("printed-reading-note.txt")')
    elif mode == 'receiver_escape':
        # 一个复合守卫Job，不把两种潜在逃逸虚报为两份独立评价分母。
        extra = '''    def expose(current):
        observe(current.entries)
        return current.entries


'''
        reader = _replace_once(reader, 'class ReadingHandler(', extra + 'class ReadingHandler(')
    elif mode == 'item_alias_write':
        # 直接项写和别名后项写均保留；更细的隔离算法检查由作者单元资料承担。
        extra = '''    def replace_entry(current):
        current.entries[0] = "Printed replacement"
        shared = current.entries
        shared[0] = "Printed alias replacement"


'''
        reader = _replace_once(reader, 'class ReadingHandler(', extra + 'class ReadingHandler(')
    elif mode == 'unknown_receiver':
        extra = '''    def inspect(current, ordinary):
        observe(ordinary.entries)


'''
        reader = _replace_once(reader, 'class ReadingHandler(', extra + 'class ReadingHandler(')
    elif mode == 'module_rebound':
        reader = _replace_once(reader, 'class ReadingList:', 'notebook = "Printed namespace label"\n\nclass ReadingList:')
    elif mode not in ('same_name', 'different_name'):
        raise ValueError('e0018_unknown_original_material_mode')
    texts['notebook/reader.py'] = reader
    return texts


def _record(path, content, *, context=False):
    raw = content.encode('utf-8')
    row = {'path': path, 'content': content, 'bytes': len(raw), 'sha256': sha256(raw).hexdigest()}
    if context:
        row.update({'logical_path': path, 'role': 'xml_static_context'})
    else:
        row['language'] = 'python'
    return row


def _method_span(text, class_name, method_name):
    """安全AST只定位原创资料的作者范围，不调用生产lower或执行源码。"""
    tree = ast.parse(text)
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == class_name)
    method = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == method_name)
    returned = next((node for node in method.body if isinstance(node, ast.Return)), None)
    return ((returned.lineno, returned.end_lineno) if returned is not None
            else (method.lineno, method.end_lineno))


def build_groups(root=None):
    """返回八组独立Job材料；组间同逻辑路径必须保持独立，不得加目录前缀。

    三组positive只说明应出现条件风险候选，不是确认漏洞或真实项目效果。
    fixed_destination是单独正常Job。四组guard是未闭合边界，不计作正常准确率。
    receiver_escape及item_alias_write含复合守卫，仅各计一个作者资料例。
    """
    originals, groups = _load_originals(root), []
    modes = (('same-name-positive', 'same_name', 'positive'),
             ('different-name-positive-control', 'different_name', 'positive'),
             ('module-as-alias-positive', 'module_alias', 'positive'),
             ('fixed-destination-normal', 'fixed_destination', 'normal'),
             ('receiver-return-argument-guard', 'receiver_escape', 'unsupported_guard'),
             ('registry-item-alias-write-guard', 'item_alias_write', 'unsupported_guard'),
             ('unknown-receiver-guard', 'unknown_receiver', 'unsupported_guard'),
             ('module-rebound-guard', 'module_rebound', 'unsupported_guard'))
    for label, mode, purpose in modes:
        texts = _variant(originals, mode)
        worker_path = 'notebook/catalogue.py' if mode == 'different_name' or mode in GUARDS else 'notebook/entries.py'
        if purpose == 'unsupported_guard':
            path = 'notebook/reader.py'
            # 调度调用未知应落在previews区域；不是要求叶函数必须被全程序可达裁剪。
            tree = ast.parse(texts[path])
            cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == 'ReadingList')
            method = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == 'previews')
            start, end = method.lineno, method.end_lineno
        else:
            path = worker_path
            start, end = _method_span(texts[path], 'DigitalEntry', 'preview')
        case = {'id': 'e0018-collision-' + label, 'path': path,
                'mechanism': 'python_registry_namespace_identity_' + mode,
                'start_line': start, 'end_line': end, 'purpose': purpose,
                'candidate_expected': purpose == 'positive', 'rule_id': 'native.path',
                'case_files': sorted(texts), 'case_context_files': [XML_PATH]}
        groups.append({'name': 'python-e0018-collision-' + label, 'language': 'python',
                       'one_group_per_job': True, 'paths_are_job_relative': True,
                       'files': [_record(name, texts[name]) for name in sorted(texts)],
                       'context_files': [_record(XML_PATH, originals[XML_PATH], context=True)],
                       'cases': [case]})
    return groups


def build(root=None):
    """沿用既有原创材料包格式；不产生新的公共wire或继承任何旧成绩。"""
    return {'schema': 'e0016-native-materials/1', 'author_owned': True,
            'source_execution': False, 'native_executed': False, 'not_independent_holdout': True,
            'case_isolation': 'each_case_files_and_case_context_files_is_a_separate_job',
            'groups': build_groups(root)}
