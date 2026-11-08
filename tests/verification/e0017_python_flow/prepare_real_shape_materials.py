"""纯静态封装六组原创资料；不导入引擎、不调用lower、不运行目标或测试。

每组必须是独立Job根，bare import的逻辑路径不能被封包前缀改变。
只返回源码、辅助配置和作者预期，统一封包与原生派发由主协调者处理。
"""
import ast
from hashlib import sha256
from pathlib import Path


SOURCE_PATHS = ('reviewkit.py', 'reviewkit/__init__.py',
                'reviewkit/activities.py', 'reviewkit/render.py')
CONSTANT_PANEL = '''class PrintedPanel(PanelBase):
    def __init__(current, label):
        current.label = label
    def get_content(current):
        return "Printed catalogue summary"


'''
BRANCHED_RENDER = '''        if current.path == "/catalogue":
            panel = CataloguePanel(current)
        else:
            panel = PrintedPanel("Printed edition")
        try:
            return panel.get_content()
        except LookupError:
            return "No printed entry"
'''


def _one_replace(text, before, after):
    """模板变化时显式报错，不能悄悄漏掉正常例或失效守卫。"""
    if text.count(before) != 1:
        raise ValueError('original_real_shape_template_changed')
    return text.replace(before, after, 1)


def _variant(originals, mode):
    texts = dict(originals)
    render, actions = texts['reviewkit/render.py'], texts['reviewkit/activities.py']
    if mode == 'fixed':
        actions = _one_replace(actions, 'open(envelope.fields["entry"][0])',
                               'open("catalogue-entry.txt")')
        actions = _one_replace(actions,
                               '"SELECT title FROM catalogue WHERE title = " + envelope.fields["title"][0]',
                               '"SELECT title FROM catalogue WHERE title = ?", ("printed catalogue",)')
    elif mode in ('branch', 'branch_overwrite'):
        render = _one_replace(render, 'class CatalogueRequest(BaseHTTPRequestHandler):',
                              CONSTANT_PANEL + 'class CatalogueRequest(BaseHTTPRequestHandler):')
        render = _one_replace(render,
                              '        panel = CataloguePanel(current)\n        return panel.get_content()\n',
                              BRANCHED_RENDER)
        if mode == 'branch_overwrite':
            render = _one_replace(render, '            panel = CataloguePanel(current)',
                                  '            current.fields = {"entry": ["printed-entry.txt"], "title": ["printed"]}\n'
                                  '            panel = CataloguePanel(current)')
    elif mode == 'unknown_module':
        # 导入和选择一并改为未提供子模块，不能过滤未闭合终点后沿已知类继续。
        if render.count('reviewkit.activities') != 2:
            raise ValueError('original_real_shape_namespace_template_changed')
        render = render.replace('reviewkit.activities', 'reviewkit.unprovided')
    elif mode == 'different_field':
        if actions.count('envelope.fields[') != 2:
            raise ValueError('original_real_shape_source_field_template_changed')
        actions = actions.replace('envelope.fields[', 'envelope.unparsed[')
    elif mode != 'input':
        raise ValueError('unregistered_original_real_shape_mode')
    texts['reviewkit/render.py'], texts['reviewkit/activities.py'] = render, actions
    return texts


def _source_row(path, content, *, role=None):
    raw = content.encode('utf-8')
    row = {'path': path, 'content': content, 'bytes': len(raw),
           'sha256': sha256(raw).hexdigest()}
    if role is None:
        row['language'] = 'python'
    else:
        row.update({'logical_path': path, 'role': role})
    return row


def _return_span(text, class_name):
    """仅解析本文件夹原创资料定位预期，不读取目标或调用生产解析器。"""
    tree = ast.parse(text)
    cls = next(node for node in tree.body if isinstance(node, ast.ClassDef) and node.name == class_name)
    method = next(node for node in cls.body if isinstance(node, ast.FunctionDef) and node.name == 'preview')
    returned = next(node for node in method.body if isinstance(node, ast.Return))
    return returned.lineno, returned.end_lineno


def build(root=None):
    """返回六个独立Job组，不继承旧作者或原生成绩。

    path为Job内逻辑路径，同名入口/包与精确子模块共存是待检机制，不能通过
    新目录前缀绕过。XML的source/sink文字仅装饰元数据，不授分析能力。
    """
    base = (Path(root) if root is not None else Path(__file__).resolve().parent) / 'materials' / 'real_shapes'
    originals = {path: (base / path).read_text(encoding='utf-8') for path in SOURCE_PATHS}
    xml_text = (base / 'settings/catalogue.xml').read_text(encoding='utf-8')
    groups = []
    modes = (('complex-positive', 'input', 'positive'),
             ('complex-fixed', 'fixed', 'normal'),
             ('branch-positive', 'branch', 'positive'),
             ('branch-overwrite', 'branch_overwrite', 'normal'),
             ('unknown-namespace', 'unknown_module', 'unsupported_guard'),
             ('different-field', 'different_field', 'unsupported_guard'))
    for label, mode, purpose in modes:
        texts = _variant(originals, mode)
        cases = []
        for suffix, cls, rule in (('path', 'FileCatalogue', 'native.path'),
                                  ('sql', 'QueryCatalogue', 'native.sql')):
            start, end = _return_span(texts['reviewkit/activities.py'], cls)
            cases.append({'id': 'e0017-real-' + label + '-' + suffix,
                          'path': 'reviewkit/activities.py',
                          'mechanism': 'python_real_shape_' + mode + '_' + suffix,
                          'start_line': start, 'end_line': end, 'purpose': purpose,
                          'candidate_expected': purpose == 'positive', 'rule_id': rule,
                          'case_files': list(SOURCE_PATHS),
                          'case_context_files': ['settings/catalogue.xml']})
        groups.append({'name': 'python-real-' + label, 'language': 'python',
                       'one_group_per_job': True, 'paths_are_job_relative': True,
                       'author_owned': True, 'not_independent_holdout': True,
                       'source_execution': False, 'native_executed': False,
                       'files': [_source_row(path, texts[path]) for path in SOURCE_PATHS],
                       'context_files': [_source_row('settings/catalogue.xml', xml_text,
                                                    role='xml_static_context')],
                       'cases': cases})
    return groups
