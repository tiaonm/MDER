"""I3显式选择的开发目录：路径使用与真实API槽位，不覆盖I2或正式规则包。"""
from copy import deepcopy

from security_engine.rules.catalog import Catalogue
from .catalogue import documents as i2_documents


VERSION = 'e-development-mechanisms/0.2.4-rc1'


def documents():
    """复用既有封闭目录；模型数据不授权执行目标，也不证明实际库版本。"""
    rules, models = deepcopy(i2_documents())
    rules['version'] = models['version'] = '0.2.4-rc1'
    # I3这两个新来源身份采用明确入口策略；旧I2目录/风格推断语义保留在旧版本。
    for model in models['models']:
        if model['id'] in ('e-dev.django-input', 'e-dev.express-input'):
            model['id'] = model['id'].replace('e-dev.', 'e-i3.', 1)
    rules['rules'].append({
        'id': 'native.path', 'cwe': 'CWE-22',
        'title': '外部输入影响文件路径使用的条件候选', 'severity': 'medium',
        'reason': '在实际API绑定及来源传播成立时，文件路径或文件响应根目录受输入影响；'
                  '规范化不等于目录约束，实际根目录、文件系统、授权和部署仍须核对。',
        'repair': '使用明确可信根目录与受限相对路径，并结合真实文件系统及授权复核；不把字符串前缀或规范化当作充分限制。',
        'languages': ['python', 'javascript'],
        'references': ['https://cwe.mitre.org/data/definitions/22.html'],
    })

    def add(identity, language, targets, role, *, rule=None, argument=0, keywords=(),
            returns=(), returns_type='unknown', returns_class=None, prefix=False, references=()):
        models['models'].append({
            'id': 'e-i3.' + identity, 'language': language, 'targets': list(targets),
            'match': 'prefix' if prefix else 'exact', 'role': role,
            'rule': 'native.' + rule if rule else None, 'argument': argument,
            'keywords': list(keywords), 'condition': 'query_text' if rule == 'sql' else 'always',
            'returns_from': list(returns), 'returns_type': returns_type,
            'returns_class': returns_class, 'sanitizes': [], 'references': list(references),
        })

    # 只有既有导入/框架能力绑定得到的这些身份才适用；不是按局部参数拼写登记来源。
    add('django-route', 'python', ('django.urls.path', 'django.urls.re_path', 'django.conf.urls.url'), 'route',
        references=('https://docs.djangoproject.com/en/5.2/topics/http/urls/',))
    add('flask-extra-input', 'python', ('flask.request.values', 'flask.request.headers'),
        'source', prefix=True, references=('https://flask.palletsprojects.com/en/stable/api/#flask.Request',))
    add('flask-json-input', 'python', ('flask.request.get_json',), 'source',
        returns_type='object', returns_class='flask.request.json',
        references=('https://flask.palletsprojects.com/en/stable/api/#flask.Request.get_json',))
    add('django-extra-input', 'python', ('django.request.headers', 'django.request.body'),
        'source', prefix=True, references=('https://docs.djangoproject.com/en/5.2/ref/request-response/',))
    add('express-header-input', 'javascript', ('express.request.headers',), 'source', prefix=True,
        references=('https://expressjs.com/en/4x/api.html#req.headers',))
    add('express-header-getter', 'javascript', ('express.request.get', 'express.request.header'), 'source',
        references=('https://expressjs.com/en/4x/api.html#req.get',))

    # 请求通用方法的URL不是第一个实参；Session必须来自实际构造身份。
    add('requests-request', 'python', ('requests.request',), 'sink', rule='ssrf', argument=1,
        keywords=('url',), references=('https://requests.readthedocs.io/en/latest/api/#requests.request',))
    add('requests-session', 'python', ('requests.Session',), 'constructor', returns_class='requests.Session',
        references=('https://requests.readthedocs.io/en/latest/api/#requests.Session',))
    add('requests-session-verb', 'python', ('requests.Session.get', 'requests.Session.post'), 'sink',
        rule='ssrf', keywords=('url',), references=('https://requests.readthedocs.io/en/latest/api/#requests.Session',))
    add('requests-session-request', 'python', ('requests.Session.request',), 'sink', rule='ssrf', argument=1,
        keywords=('url',), references=('https://requests.readthedocs.io/en/latest/api/#requests.Session.request',))
    # HTTP配置对象仅由私有槽位投影目的字段，headers/body不作为主机来源。
    add('node-http-destination', 'javascript', ('http.request', 'http.get', 'https.request', 'https.get'),
        'sink', rule='ssrf', references=('https://nodejs.org/docs/latest-v20.x/api/http.html#httprequestoptions-callback',))
    add('sqlite-connection-query', 'python', ('sqlite3.connection.execute',), 'sink', rule='sql',
        references=('https://docs.python.org/3/library/sqlite3.html#sqlite3.Connection.execute',))
    add('pg-client', 'javascript', ('pg.Client',), 'constructor', returns_class='pg.Client',
        references=('https://node-postgres.com/apis/client',))
    add('pg-client-query', 'javascript', ('pg.Client.query',), 'sink', rule='sql',
        references=('https://node-postgres.com/apis/client',))

    add('python-open-path', 'python', ('builtin.open', 'builtins.open', 'io.open'), 'sink', rule='path',
        keywords=('file',), references=('https://docs.python.org/3/library/functions.html#open',))
    # 构造记录路径来源；Path方法由私有绑定层显式注入receiver到槽0。
    # 无receiver或动态成员不能用此数据模型猜出路径对象。
    add('pathlib-path', 'python', ('pathlib.Path',), 'constructor', returns=(0,),
        returns_type='object', returns_class='pathlib.Path',
        references=('https://docs.python.org/3/library/pathlib.html#pathlib.Path',))
    add('pathlib-file-use', 'python', ('pathlib.Path.open', 'pathlib.Path.read_text', 'pathlib.Path.read_bytes',
        'pathlib.Path.write_text', 'pathlib.Path.write_bytes'), 'sink', rule='path',
        references=('https://docs.python.org/3/library/pathlib.html',))
    # 多段拼接由私有受限路径流解释器处理；空returns_from不表示任意模型均可变参。
    # 这些模型没有sanitizes：resolve/normalize/join均不能证明路径被约束在可信根内。
    add('pathlib-compose', 'python', ('pathlib.Path.joinpath',),
        'flow', returns_type='object', returns_class='pathlib.Path',
        references=('https://docs.python.org/3/library/pathlib.html',))
    add('pathlib-normalize', 'python', ('pathlib.Path.resolve', 'pathlib.Path.absolute', 'pathlib.Path.expanduser'),
        'flow', returns=(0,), returns_type='object', returns_class='pathlib.Path',
        references=('https://docs.python.org/3/library/pathlib.html',))
    add('python-path-compose', 'python', ('os.path.join', 'posixpath.join', 'ntpath.join'),
        'flow', returns_type='str', references=('https://docs.python.org/3/library/os.path.html#os.path.join',))
    add('python-path-normalize', 'python', ('os.path.normpath', 'os.path.abspath', 'os.path.realpath',
        'posixpath.normpath', 'posixpath.abspath', 'posixpath.realpath',
        'ntpath.normpath', 'ntpath.abspath', 'ntpath.realpath'), 'flow', returns=(0,), returns_type='str',
        references=('https://docs.python.org/3/library/os.path.html',))
    add('flask-send-file', 'python', ('flask.send_file',), 'sink', rule='path', keywords=('path_or_file',),
        references=('https://flask.palletsprojects.com/en/stable/api/#flask.send_file',))
    # send_from_directory的可信固定directory可约束相对子路径；不能把所有path都判为风险。
    # 主槽是directory，私有路径判定器另核path形状及未知根限制，而不添加公共condition。
    add('flask-directory-file', 'python', ('flask.send_from_directory',), 'sink', rule='path', keywords=('directory',),
        references=('https://flask.palletsprojects.com/en/stable/api/#flask.send_from_directory',))

    fs_targets = ('fs.readFile', 'fs.readFileSync', 'fs.writeFile', 'fs.writeFileSync',
                  'fs.appendFile', 'fs.appendFileSync', 'fs.open', 'fs.openSync',
                  'fs.createReadStream', 'fs.createWriteStream')
    add('node-file-path', 'javascript', fs_targets, 'sink', rule='path',
        references=('https://nodejs.org/api/fs.html',))
    add('node-promises-file-path', 'javascript', tuple(prefix + '.' + name
        for prefix in ('fs.promises', 'fs/promises') for name in ('readFile', 'writeFile', 'appendFile', 'open')),
        'sink', rule='path', references=('https://nodejs.org/api/fs.html#promises-api',))
    add('node-path-compose', 'javascript', ('path.join', 'path.resolve', 'path.posix.join',
        'path.posix.resolve', 'path.win32.join', 'path.win32.resolve'), 'flow', returns_type='str',
        references=('https://nodejs.org/api/path.html',))
    add('node-path-normalize', 'javascript', ('path.normalize', 'path.posix.normalize', 'path.win32.normalize'),
        'flow', returns=(0,), returns_type='str', references=('https://nodejs.org/api/path.html#pathnormalizepath',))
    add('express-send-file', 'javascript', ('express.response.sendFile',), 'sink', rule='path',
        references=('https://expressjs.com/en/4x/api.html#res.sendFile',))
    add('express-download', 'javascript', ('express.response.download',), 'sink', rule='path',
        references=('https://expressjs.com/en/4x/api.html#res.download',))
    # E0013另版：真正导入的popen在调用时使用命令槽；随后read不是新的命令模型。
    add('python-popen-command', 'python', ('os.popen',), 'sink', rule='command', keywords=('cmd',),
        references=('https://docs.python.org/3/library/os.html#os.popen',))
    # 混合DB配置分支仅在每一叶均为批准驱动时归为条件性DB-API身份。
    # 不保证方言/paramstyle，也不把Cursor.query等非共同接口一并猜成已支持。
    add('python-dbapi-connection', 'python', ('dbapi.connect', 'psycopg2.connect', 'pymysql.connect',
        'pymssql.connect', 'cx_Oracle.connect'), 'constructor', returns_class='dbapi.connection',
        references=('https://peps.python.org/pep-0249/',))
    add('python-dbapi-cursor', 'python', ('dbapi.connection.cursor',), 'constructor', returns_class='dbapi.cursor',
        references=('https://peps.python.org/pep-0249/',))
    add('python-dbapi-execute', 'python', ('dbapi.cursor.execute',), 'sink', rule='sql',
        references=('https://peps.python.org/pep-0249/',))
    add('python-string-format', 'python', ('builtin.str.literal.format', 'builtin.str.format'), 'flow',
        returns_type='str', returns_class='builtin.str',
        references=('https://docs.python.org/3/library/string.html#format-string-syntax',))
    add('sequelize-instance', 'javascript', ('sequelize.Sequelize', 'sequelize'), 'constructor',
        returns_class='sequelize.instance', references=('https://sequelize.org/docs/v6/core-concepts/raw-queries/',))
    add('sequelize-raw-query', 'javascript', ('sequelize.instance.query',), 'sink', rule='sql',
        references=('https://sequelize.org/docs/v6/core-concepts/raw-queries/',))
    # Router实例必须来自真正导入的Express构造器；仅沿原get/post登记处理器角色。
    # 不按变量名猜框架，不把use/all/动态路由链或嵌套挂载当作已证明的可达关系。
    add('express-router', 'javascript', ('express.Router',), 'constructor',
        returns_class='express.router', references=('https://expressjs.com/en/4x/api.html#express.router',))
    add('express-router-route', 'javascript', ('express.router.get', 'express.router.post'), 'route',
        references=('https://expressjs.com/en/4x/api.html#router.METHOD',))
    # 用户明确批准的可能接收者风险；只由私有来源链假设启动，不冒充唯一API绑定。
    # 旧目录没有此descriptor时，所有may关系/规划/候选均关闭，旧guard语义不变。
    add('possible-sequelize-query', 'javascript', ('hypothesis.sequelize.instance.query',), 'sink', rule='sql',
        references=('https://sequelize.org/docs/v6/core-concepts/raw-queries/',))
    # E0016：不是新PG/fs/fetch sink；准确内建前置调用只声明身份，未知效果不当纯。
    add('node-console-log', 'javascript', ('builtin.console.log',), 'opaque',
        references=('https://nodejs.org/api/console.html#consolelogdata-args',))
    add('node-abort-timeout', 'javascript', ('builtin.AbortSignal.timeout',), 'opaque',
        references=('https://nodejs.org/api/globals.html#static-method-abortsignaltimeoutdelay',))
    add('node-module-path-context', 'javascript', ('builtin.__dirname', 'builtin.__filename'), 'intrinsic',
        returns_type='str', references=('https://nodejs.org/api/modules.html#__dirname',))
    models['models'][-1]['condition'] = 'node_module_context'
    add('httpserver-path', 'python', ('http.server.request.path',), 'source',
        references=('https://docs.python.org/3/library/http.server.html#http.server.BaseHTTPRequestHandler.path',))
    add('httpserver-headers', 'python', ('http.server.request.headers',), 'source', prefix=True,
        references=('https://docs.python.org/3/library/http.server.html#http.server.BaseHTTPRequestHandler.headers',))
    add('httpserver-stream', 'python', ('http.server.request.rfile.read', 'http.server.request.rfile.readline'), 'source',
        references=('https://docs.python.org/3/library/http.server.html#http.server.BaseHTTPRequestHandler.rfile',))
    add('httpserver-parameters', 'python', ('http.server.request.parameters',), 'source', prefix=True,
        references=('https://docs.python.org/3/library/urllib.parse.html#urllib.parse.parse_qs',))
    add('python-url-parts', 'python', ('urllib.parse.urlparse', 'urllib.parse.urlsplit'), 'flow',
        returns=(0,), returns_type='object', returns_class='python.urlparts', keywords=('url',),
        references=('https://docs.python.org/3/library/urllib.parse.html#url-parsing',))
    add('python-query-values', 'python', ('urllib.parse.parse_qs', 'urllib.parse.parse_qsl'), 'flow',
        returns=(0,), returns_type='object', keywords=('qs',),
        references=('https://docs.python.org/3/library/urllib.parse.html#urllib.parse.parse_qs',))
    add('python-string-join', 'python', ('builtin.str.literal.join', 'builtin.str.join'), 'flow',
        returns=(0, 1), returns_type='str', returns_class='builtin.str',
        references=('https://docs.python.org/3/library/stdtypes.html#str.join',))
    add('python-check-output', 'python', ('subprocess.check_output',), 'sink', rule='command', keywords=('args',),
        references=('https://docs.python.org/3/library/subprocess.html#subprocess.check_output',))
    models['models'][-1]['condition'] = 'shell_true'
    add('python-url-open', 'python', ('urllib.request.urlopen',), 'sink', rule='ssrf', keywords=('url',),
        references=('https://docs.python.org/3/library/urllib.request.html#urllib.request.urlopen',))
    return rules, models


def catalogue():
    """显式取得I3目录；调用方仍负责准确包摘要和候选准入。"""
    return Catalogue.parse(*documents())
