"""三个风险机制的开发目录；沿既有Catalogue/模型解释器，非第二扫描器。"""
from copy import deepcopy
from security_engine.rules.catalog import Catalogue

VERSION = 'e-development-mechanisms/0.1.0-rc1'


def documents():
    """每次返回独立数据，调用者不可借修改目录影响下一次分析或正式包。"""
    specs = (
        ('sql', 'CWE-89', '查询结构来自外部输入的条件候选'),
        ('ssrf', 'CWE-918', '外部输入影响目的地址的条件候选'),
        ('command', 'CWE-78', '显式命令解释上下文中的条件候选'),
    )
    rules = {'schema': 'se.rule_pack/1', 'id': 'e-development-mechanisms', 'version': '0.1.0-rc1',
             'license': 'CC0-1.0', 'rules': [
                 {'id': 'native.' + n, 'cwe': cwe, 'title': title, 'severity': 'medium',
                  'reason': '静态来源关系与模型条件成立；真实环境和可利用性未验证。',
                  'repair': '按接口语义使用结构/参数分离、明确允许域或避免不必要解释器。',
                  'languages': ['python', 'javascript'],
                  'references': ['https://cwe.mitre.org/data/definitions/' + cwe[4:] + '.html']}
                 for n, cwe, title in specs]}
    models = []

    def add(identity, language, targets, role, *, rule=None, condition='always', keywords=(),
            returns=(), returns_type='unknown', returns_class=None, prefix=False):
        models.append({'id': 'e-dev.' + identity, 'language': language, 'targets': list(targets),
            'match': 'prefix' if prefix else 'exact', 'role': role,
            'rule': 'native.' + rule if rule else None, 'argument': 0, 'keywords': list(keywords),
            'condition': condition, 'returns_from': list(returns), 'returns_type': returns_type,
            'returns_class': returns_class, 'sanitizes': [], 'references': []})

    # 角色必须由既有静态绑定获得；熟悉的参数拼写或项目名称不产生新模型身份。
    add('django-input', 'python', ('django.request.GET', 'django.request.POST'), 'source', prefix=True)
    add('flask-input', 'python', ('flask.request.args', 'flask.request.form', 'flask.request.json'), 'source', prefix=True)
    add('express-input', 'javascript', ('express.request.query', 'express.request.body', 'express.request.params'), 'source', prefix=True)
    add('express-application', 'javascript', ('express',), 'constructor', returns_class='express.application')
    add('express-route', 'javascript', ('express.application.get', 'express.application.post'), 'route')
    add('sqlite-connection', 'python', ('sqlite3.connect',), 'constructor', returns_class='sqlite3.connection')
    add('sqlite-cursor', 'python', ('sqlite3.connection.cursor',), 'constructor', returns_class='sqlite3.cursor')
    # sqlite执行槽仅登记已支持的位置形式，不将其他DB驱动的sql关键字签名套过来。
    add('sqlite-query', 'python', ('sqlite3.cursor.execute',), 'sink', rule='sql', condition='query_text')
    add('pg-pool', 'javascript', ('pg.Pool',), 'constructor', returns_class='pg.Pool')
    add('pg-query', 'javascript', ('pg.Pool.query',), 'sink', rule='sql', condition='query_text')
    add('requests-url', 'python', ('requests.get', 'requests.post'), 'sink', rule='ssrf', keywords=('url',))
    add('fetch-url', 'javascript', ('builtin.fetch',), 'sink', rule='ssrf')
    add('python-process', 'python', ('subprocess.run',), 'sink', rule='command', condition='shell_true', keywords=('args',))
    add('node-command', 'javascript', ('child_process.exec',), 'sink', rule='command')
    add('node-process', 'javascript', ('child_process.execFile',), 'sink', rule='command', condition='shell_true')
    # 解码保留输入来源；不会被登记为全上下文安全清洗或改写目标源码。
    add('python-url-decode', 'python', ('urllib.parse.unquote', 'urllib.parse.unquote_plus'), 'flow', keywords=('string',), returns=(0,), returns_type='str')
    add('javascript-url-decode', 'javascript', ('builtin.decodeURIComponent',), 'flow', returns=(0,), returns_type='str')
    return deepcopy(rules), {'schema': 'se.function_model_pack/1', 'id': 'e-development-mechanisms',
                             'version': '0.1.0-rc1', 'license': 'CC0-1.0', 'models': models}


def catalogue():
    return Catalogue.parse(*documents())
