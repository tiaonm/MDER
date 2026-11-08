"""外部评估资料的原件登记与声明审核；标签不代替来源或独立真值。"""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import base64
import binascii
import io
import re
import tokenize
import uuid
from pathlib import PurePosixPath
from urllib.parse import unquote, urlsplit

from psycopg.types.json import Jsonb
from ...store import timestamp
from .. import contracts as c

TABLE = 'd9_product.security_rule_dataset_records'
REVIEW_ORIGIN = 'operator_attestation_not_independent_platform_verdict'
DELEGATED_ORIGIN = 'delegated_source_review_not_independent_operator'
MAX_RECORDS, MAX_FAMILIES, MAX_STORED_BYTES = 100, 20, 16 * 1024 * 1024
_KEY = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$')
_REVISION = re.compile(r'^(?:[0-9a-f]{40}|[0-9a-f]{64})$')
_DEVELOPMENT_REPOS = {'pygoat', 'nodegoat', 'goof', 'nodejs-goof'}


def _identifier(value):
    """业务标识只用于JSON/精确SQL参数，不能携带路径或未知结构。"""
    if type(value) is not str or not value or len(value) > 160:
        c.fail('RULE_DATASET_ID', '资料标识必须是有界非空字符串。')
    return value


class DatasetRepository:
    """独立追加表；保持旧AI/规则表和它们的kind约束不变。"""
    def __init__(self, store):
        self.store = store

    def ready(self, db=None):
        # 只读to_regclass；普通GET永远不创建表或运行迁移。
        if db is None:
            with self.store.connect() as conn:
                return self.ready(conn)
        return bool(db.execute("SELECT to_regclass('d9_product.security_rule_dataset_records') AS ref").fetchone()['ref'])

    def require(self, db):
        if not self.ready(db):
            c.fail('RULE_DATASET_SCHEMA', '评估资料表尚未显式准备。', 503)

    def lock(self, db, subject):
        self.require(db)
        db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',
            ('security-rule-datasets:' + self.store.workspace + ':' + _identifier(subject),))

    def checked(self, row):
        # 同时核数据库索引身份与规范payload摘要，不能只信payload自带字段。
        value = row['payload']
        if (type(value) is not dict or row['kind'] != 'dataset'
            or value.get('workspace') != self.store.workspace or value.get('id') != row['id']
            or c.digest(c.encoded(value)) != row['payload_sha256']):
            c.fail('RULE_DATASET_RECORD', '资料数据库原件身份或摘要不符。', 409)
        return deepcopy(value)

    def list(self, kind='dataset', subject=None, db=None):
        if kind != 'dataset':
            c.fail('RULE_DATASET_KIND', '资料记录种类无效。')
        if db is None:
            with self.store.connect() as conn:
                return self.list(kind, subject, conn)
        self.require(db)
        sql = 'SELECT id,kind,payload,payload_sha256 FROM ' + TABLE + ' WHERE workspace=%s AND kind=%s'
        args = [self.store.workspace, 'dataset']
        if subject is not None:
            sql += ' AND subject=%s'; args.append(_identifier(subject))
        rows = db.execute(sql + ' ORDER BY created_at,id LIMIT 5001', args).fetchall()
        if len(rows) > 5000:
            c.fail('RULE_DATASET_LIMIT', '资料历史超过读取上限，未截断冒充完整。', 409)
        return [self.checked(row) for row in rows]

    def get(self, kind, identity, db=None):
        if kind != 'dataset':
            c.fail('RULE_DATASET_KIND', '资料记录种类无效。')
        if db is None:
            with self.store.connect() as conn:
                return self.get(kind, identity, conn)
        self.require(db)
        row = db.execute('SELECT id,kind,payload,payload_sha256 FROM ' + TABLE
            + ' WHERE workspace=%s AND kind=%s AND id=%s',
            (self.store.workspace, 'dataset', _identifier(identity))).fetchone()
        if row is None:
            c.fail('RULE_DATASET_NOT_FOUND', '当前工作区没有此资料版本。', 404)
        return self.checked(row)

    def insert(self, db, kind, subject, value):
        self.require(db)
        if kind != 'dataset' or value.get('workspace') != self.store.workspace:
            c.fail('RULE_DATASET_SCOPE', '资料记录种类或工作区不符。')
        db.execute('INSERT INTO ' + TABLE + '(workspace,kind,id,subject,payload,payload_sha256,created_at)'
            + ' VALUES (%s,%s,%s,%s,%s,%s,%s)',
            (self.store.workspace, 'dataset', _identifier(value['id']), _identifier(subject),
             Jsonb(value), c.digest(c.encoded(value)), value['created_at']))


def _key(value):
    if type(value) is not str or not _KEY.fullmatch(value):
        c.fail('RULE_DATASET_KEY', '文件或用例ID格式无效。')
    return value


def _origin(value):
    c.fields(value, {'url', 'revision', 'license'})
    url = c.text(value['url'], 2048, '上游原件URL')
    revision = value['revision']
    if type(revision) is not str or not _REVISION.fullmatch(revision):
        c.fail('RULE_DATASET_REVISION', '上游修订必须是准确小写commit摘要。')
    try:
        parsed = urlsplit(url)
        valid = (parsed.scheme == 'https' and bool(parsed.hostname) and parsed.port in (None, 443)
            and parsed.username is None and parsed.password is None and not parsed.query and not parsed.fragment)
    except ValueError:
        valid = False
    if not valid:
        c.fail('RULE_DATASET_URL', '需要无凭据、查询参数或片段的HTTPS原件URL。')
    pieces = [p.casefold() for p in unquote(parsed.path).split('/') if p]
    if revision not in pieces:
        c.fail('RULE_DATASET_URL_REVISION', '原件URL须包含登记的准确修订，不能引用浮动分支。')
    # 按仓库名排除开发三项目及其常见派生名；不把URL声明当平台抓取证明。
    if any(p.removesuffix('.git') in _DEVELOPMENT_REPOS for p in pieces):
        c.fail('RULE_DATASET_CONTAMINATION', '已用于开发的三项目不能作为外部保留资料。', 409)
    return {'url': url, 'revision': revision, 'license': c.text(value['license'], 128, '许可说明')}


def _decode_file(value, *, dependency=False, runtime=False):
    """声明材料独立分型；0.4另接.python-version，不占源码/用例分母。"""
    c.fields(value, {'id', 'path', 'content_base64', 'sha256', 'origin'})
    identity = _key(value['id']); path = c.relative_path(value['path'])
    allowed = {'requirements.txt'} | ({'.python-version'} if runtime else set())
    if dependency and PurePosixPath(path).name not in allowed:
        c.fail('RULE_DATASET_DEPENDENCY', '声明材料仅接受当前准确配方准许的文件角色。')
    if not dependency and PurePosixPath(path).suffix.lower() != '.py':
        c.fail('RULE_DATASET_LANGUAGE', '本方法仅登记Python .py原始资料。')
    c.sha(value['sha256']); encoded = value['content_base64']
    if type(encoded) is not str or len(encoded) > 4 * ((256 * 1024 + 2) // 3):
        c.fail('RULE_DATASET_BYTES', '单个资料文件超过256KiB或编码无效。')
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError):
        c.fail('RULE_DATASET_BASE64', '资料文件不是规范base64。')
    if (len(raw) > 256 * 1024 or base64.b64encode(raw).decode('ascii') != encoded
        or c.digest(raw) != value['sha256']):
        c.fail('RULE_DATASET_FILE_DIGEST', '资料原字节与声明摘要不符。', 409)
    try:
        # 依赖格式不是Python，首行注释不按PEP263解释，但同样严格核UTF-8。
        encoding = 'utf-8' if dependency else tokenize.detect_encoding(io.BytesIO(raw).readline)[0]
        if encoding.replace('_', '-').lower() not in ('utf-8', 'utf-8-sig'):
            raise ValueError('unsupported encoding')
        raw.decode('utf-8-sig')
    except (UnicodeError, SyntaxError, ValueError):
        c.fail('RULE_DATASET_ENCODING', '资料须为与当前引擎一致的UTF-8或UTF-8 BOM编码。')
    # 不ast.parse/import这里的源码；语法与能力缺口由后续真实评估保留。
    return {'id': identity, 'path': path, 'content_base64': encoded, 'sha256': value['sha256'],
        'bytes': len(raw), 'origin': _origin(value['origin'])}, raw


def _manifest(payload):
    """闭合登记载荷；原字节、行范围和oracle来源分别验证，不执行源码。"""
    has_dependencies = type(payload) is dict and 'dependency_files' in payload
    c.fields(payload, {'name', 'recipe_sha256', 'files', 'cases'} | ({'dependency_files'} if has_dependencies else set()))
    name = c.text(payload['name'], 160, '资料名称'); c.sha(payload['recipe_sha256'])
    if type(payload['files']) is not list or not 1 <= len(payload['files']) <= 32:
        c.fail('RULE_DATASET_FILES', '资料需要1至32个文件。')
    files, by_id, paths, total = [], {}, set(), 0
    for item in payload['files']:
        normalized, raw = _decode_file(item)
        if normalized['id'] in by_id or normalized['path'] in paths:
            c.fail('RULE_DATASET_DUPLICATE', '资料文件ID或路径重复。')
        files.append(normalized); by_id[normalized['id']] = raw; paths.add(normalized['path']); total += len(raw)
    dependencies = []
    if has_dependencies:
        from . import recipe_registry
        if not recipe_registry.supports_dependency_materials(payload['recipe_sha256']):
            c.fail('RULE_DATASET_METHOD', '依赖原件仅适用明确登记的新版配方，旧方法未扩大输入。', 409)
        if type(payload['dependency_files']) is not list or not 1 <= len(payload['dependency_files']) <= 16:
            c.fail('RULE_DATASET_DEPENDENCY', '依赖上下文需要1至16份准确原件。')
        dependency_ids = set()
        for item in payload['dependency_files']:
            normalized, raw = _decode_file(item, dependency=True,
                runtime=recipe_registry.supports_runtime_materials(payload['recipe_sha256']))
            if normalized['id'] in by_id or normalized['id'] in dependency_ids or normalized['path'] in paths:
                c.fail('RULE_DATASET_DUPLICATE', '依赖与源码文件ID或路径重复。')
            dependencies.append(normalized); dependency_ids.add(normalized['id'])
            paths.add(normalized['path']); total += len(raw)
        for dependency in dependencies:
            # 相对路径不能把另一仓库/修订的版本借给本源码；同时核URL原目录映射。
            parent = PurePosixPath(dependency['path']).parent
            covered = [file for file in files if PurePosixPath(file['path']).is_relative_to(parent)]
            dep_origin = dependency['origin']; dep_url = urlsplit(dep_origin['url'])
            upstream_parent = PurePosixPath(unquote(dep_url.path)).parent
            if not covered:
                c.fail('RULE_DATASET_DEPENDENCY_SCOPE', '依赖没有同目录树中的源码消费者。', 409)
            for file in covered:
                origin = file['origin']; url = urlsplit(origin['url'])
                relative = PurePosixPath(file['path']).relative_to(parent)
                if (origin['revision'] != dep_origin['revision'] or url.netloc != dep_url.netloc
                    or PurePosixPath(unquote(url.path)) != upstream_parent / relative):
                    c.fail('RULE_DATASET_DEPENDENCY_SCOPE', '依赖与源码的原仓库、修订或目录映射不一致。', 409)
    if total > 1024 * 1024:
        c.fail('RULE_DATASET_BYTES', '单份资料原字节超过1MiB。')
    if type(payload['cases']) is not list or not 1 <= len(payload['cases']) <= 64:
        c.fail('RULE_DATASET_CASES', '资料需要1至64个具名用例。')
    cases, seen, ranges = [], set(), {}
    for item in payload['cases']:
        c.fields(item, {'id', 'file_id', 'start_line', 'end_line', 'expected', 'oracle'})
        identity, file_id = _key(item['id']), _key(item['file_id'])
        if identity in seen or file_id not in by_id:
            c.fail('RULE_DATASET_CASE_REFERENCE', '用例ID重复或引用未登记文件。')
        start, end = item['start_line'], item['end_line']
        if (type(start) is not int or type(end) is not int or start < 1 or end < start
            or end > len(by_id[file_id].splitlines(keepends=True))):
            c.fail('RULE_DATASET_RANGE', '用例行范围无效，不能补造源码位置。')
        if any(not (end < a or start > b) for a, b in ranges.setdefault(file_id, [])):
            c.fail('RULE_DATASET_OVERLAP', '同文件用例区间不得重叠重复计数。')
        expected = item['expected']
        if type(expected) is not str or expected not in {'candidate', 'no_candidate', 'gap'}:
            c.fail('RULE_DATASET_EXPECTED', '只接候选、近似正常或明确缺口的固定预期。')
        oracle = item['oracle']; c.fields(oracle, {'kind', 'reference', 'note'})
        if type(oracle['kind']) is not str or oracle['kind'] not in {'upstream_annotation', 'operator_review_required'}:
            c.fail('RULE_DATASET_ORACLE', '预期来源类别无效，不能伪造独立真值。')
        cases.append({**deepcopy(item), 'oracle': {'kind': oracle['kind'],
            'reference': c.text(oracle['reference'], 2048, '预期来源引用'),
            'note': c.text(oracle['note'], 2048, '预期映射说明')}})
        seen.add(identity); ranges[file_id].append((start, end))
    return {'name': name, 'recipe_sha256': payload['recipe_sha256'], 'files': files,
        **({'dependency_files': dependencies} if has_dependencies else {}),
        'cases': cases, 'source_bytes': total,
        'all_oracles_upstream': all(r['oracle']['kind'] == 'upstream_annotation' for r in cases)}


def _verified(row, workspace):
    """数据库payload摘要以外，再核载荷内摘要、文件和区间，防止标签补事实。"""
    base_fields = {'schema', 'id', 'dataset_id', 'revision', 'previous_id', 'workspace', 'created_at', 'actor',
        'name', 'recipe_sha256', 'files', 'cases', 'source_bytes', 'all_oracles_upstream', 'status',
        'external_provenance', 'external_independence', 'review_origin', 'review_actor', 'review_note', 'expires_at', 'sha256'}
    # 已存载荷也遵守闭合字段，不让重算摘要把未知标签升级为可用审批事实。
    c.fields(row, base_fields | ({'review_confirmations'} if type(row) is dict and 'review_confirmations' in row else set())
        | ({'dependency_files'} if type(row) is dict and 'dependency_files' in row else set()))
    if (row.get('workspace') != workspace or row.get('sha256') !=
        c.digest(c.encoded({k: v for k, v in row.items() if k != 'sha256'}))):
        c.fail('RULE_DATASET_DIGEST', '资料载荷身份或摘要不符。', 409)
    if (row.get('schema') != 'experience-rule-dataset/1'
        or type(row.get('revision')) is not int or row['revision'] < 1
        or type(row.get('dataset_id')) is not str or not re.fullmatch(r'erds-[0-9a-f]{32}', row['dataset_id'])
        or type(row.get('status')) is not str or row['status'] not in {'pending', 'approved', 'rejected', 'withdrawn'}
        or type(row.get('actor')) is not str or not row['actor']):
        c.fail('RULE_DATASET_RECORD', '资料记录结构或审核状态不符。', 409)
    if type(row['files']) is not list or not all(type(f) is dict for f in row['files']):
        c.fail('RULE_DATASET_RECORD', '资料文件清单必须为准确对象数组。', 409)
    if row['status'] == 'approved':
        try:
            expires = datetime.fromisoformat(row['expires_at'])
            valid = expires.tzinfo is not None and expires.utcoffset() is not None
        except (ValueError, KeyError, TypeError):
            valid = False
        if not valid:
            c.fail('RULE_DATASET_EXPIRY', '批准资料缺少有效的带时区期限。', 409)
    source = {'name': row['name'], 'recipe_sha256': row['recipe_sha256'],
        'files': [{k: v for k, v in f.items() if k != 'bytes'} for f in row['files']], 'cases': row['cases']}
    if 'dependency_files' in row:
        if type(row['dependency_files']) is not list or not all(type(f) is dict for f in row['dependency_files']):
            c.fail('RULE_DATASET_RECORD', '依赖原件清单必须为准确对象数组。', 409)
        source['dependency_files'] = [{k: v for k, v in f.items() if k != 'bytes'} for f in row['dependency_files']]
    normalized = _manifest(source)
    if any(row.get(k) != v for k, v in normalized.items()):
        c.fail('RULE_DATASET_CONTENT', '资料原件与保存的清单/字节计量不符。', 409)
    if row['id'] != row['dataset_id'] + ':' + str(row['revision']):
        c.fail('RULE_DATASET_VERSION', '资料版本身份不符。', 409)
    return row


class Datasets:
    """所有写动作共用datasets锁，审批不覆盖源文件或旧决定。"""
    def __init__(self, broker):
        self.broker, self.store = broker, broker.store
        self.repo = DatasetRepository(self.store)

    def ready(self):
        return self.repo.ready()

    def get(self, version, db=None):
        return _verified(self.repo.get('dataset', version, db), self.store.workspace)

    def _rows(self, db=None):
        return [_verified(r, self.store.workspace) for r in self.repo.list('dataset', db=db)]

    def _quota(self, rows, source_bytes, *, new_family=False):
        if (len(rows) >= MAX_RECORDS or sum(r['source_bytes'] for r in rows) + source_bytes > MAX_STORED_BYTES
            or new_family and len({r['dataset_id'] for r in rows}) >= MAX_FAMILIES):
            c.fail('RULE_DATASET_QUOTA', '资料登记容量不足；保留历史，不自动扩容或删除。', 409)

    def _save(self, db, values):
        values['sha256'] = c.digest(c.encoded(values))
        self.repo.insert(db, 'dataset', values['dataset_id'], values)
        return values

    def history(self):
        if not self.ready():
            return {'schema': 'experience-rule-dataset-view/1', 'items': [], 'history': [], 'schema_ready': False}
        rows = self._rows(); latest = {}
        # 前端总览只返回摘要；sha256仍指向get(version)的完整原件，不指向此派生投影。
        views = []
        for row in rows:
            value = deepcopy(row)
            value['files'] = [{k: v for k, v in f.items() if k != 'content_base64'} for f in value['files']]
            if 'dependency_files' in value:
                # GET历史与源码同样脱正文；完整字节只在准确原件下载中返回。
                value['dependency_files'] = [{k: v for k, v in f.items() if k != 'content_base64'}
                                             for f in value['dependency_files']]
            value['content_omitted'] = True
            value['effective_status'] = row['status']
            if row['status'] == 'approved' and datetime.fromisoformat(row['expires_at']) <= datetime.now(timezone.utc):
                value['effective_status'] = 'expired'
            views.append(value)
            prior = latest.get(value['dataset_id'])
            if prior is None or prior['revision'] < value['revision']:
                latest[value['dataset_id']] = value
        return {'schema': 'experience-rule-dataset-view/1', 'schema_ready': True,
            'items': list(latest.values()), 'history': views,
            'notice': '来源是操作者声明及原字节，不是平台独立真值；未知预期可作参考但不成为正式晋级证据。'}

    def register(self, payload, key):
        values = _manifest(payload)
        def op(db):
            self.repo.lock(db, 'datasets'); rows = self._rows(db); self._quota(rows, values['source_bytes'], new_family=True)
            identity = 'erds-' + uuid.uuid4().hex
            return self._save(db, {'schema': 'experience-rule-dataset/1', 'id': identity + ':1',
                'dataset_id': identity, 'revision': 1, 'previous_id': None, 'workspace': self.store.workspace,
                'created_at': timestamp(), 'actor': self.store.actor, **values, 'status': 'pending',
                'external_provenance': 'operator_declared_not_verified', 'external_independence': 'not_attested',
                'review_origin': None, 'review_actor': None, 'review_note': None, 'expires_at': None})
        return self.store.command(key, 'rule.dataset.register', payload, op)

    def review(self, identity, payload, key):
        identity = _identifier(identity)
        c.fields(payload, {'expected_previous_id', 'status', 'note', 'confirm_origin', 'confirm_oracle', 'confirm_separation'}
            | ({'origin'} if type(payload) is dict and 'origin' in payload else set()))
        _identifier(payload['expected_previous_id'])
        origin = payload.get('origin', 'operator')
        if type(origin) is not str or origin not in {'operator', 'delegated_source_review'}:
            c.fail('RULE_DATASET_REVIEW_ORIGIN', '审核来源只能为操作员声明或明确委托的源码复核。')
        status = payload['status']
        if type(status) is not str or status not in {'approved', 'rejected', 'withdrawn'}:
            c.fail('RULE_DATASET_STATUS', '资料只能明确批准、否决或撤回。')
        for name in ('confirm_origin', 'confirm_oracle', 'confirm_separation'):
            if type(payload[name]) is not bool:
                c.fail('RULE_DATASET_CONFIRM', '来源、预期与分离声明必须是明确布尔值。')
        note = c.text(payload['note'], 4000, '资料审核说明')
        if status == 'approved' and (len(note) < 20 or not all(payload[n] for n in ('confirm_origin', 'confirm_oracle', 'confirm_separation'))):
            c.fail('RULE_DATASET_CONFIRM', '批准需明确核对来源、预期、开发资料分离并给充分说明。', 409)
        def op(db):
            self.repo.lock(db, 'datasets'); rows = self._rows(db)
            family = [r for r in rows if r['dataset_id'] == identity]
            if not family:
                c.fail('RULE_DATASET_NOT_FOUND', '当前工作区没有此资料。', 404)
            prior = max(family, key=lambda r: r['revision'])
            if prior['id'] != payload['expected_previous_id']:
                c.fail('RULE_DATASET_CONFLICT', '资料已变化，请刷新；未覆盖旧审核。', 409)
            allowed = {'approved': {'pending', 'rejected'}, 'rejected': {'pending'}, 'withdrawn': {'approved'}}
            if prior['status'] not in allowed[status]:
                c.fail('RULE_DATASET_TRANSITION', '资料状态不能按该动作静默重新激活。', 409)
            self._quota(rows, prior['source_bytes'])
            value = {**deepcopy(prior), 'id': identity + ':' + str(prior['revision'] + 1),
                'revision': prior['revision'] + 1, 'previous_id': prior['id'], 'created_at': timestamp(),
                'actor': self.store.actor, 'status': status,
                'review_origin': REVIEW_ORIGIN if origin == 'operator' else DELEGATED_ORIGIN,
                'review_actor': self.store.actor, 'review_note': note,
                'review_confirmations': {n: payload[n] for n in ('confirm_origin', 'confirm_oracle', 'confirm_separation')},
                'external_independence': ('operator_attested' if origin == 'operator' else DELEGATED_ORIGIN)
                    if status == 'approved' else 'not_attested',
                'expires_at': (datetime.now(timezone.utc) + timedelta(days=90)).isoformat() if status == 'approved' else prior['expires_at']}
            value.pop('sha256', None)
            return self._save(db, value)
        return self.store.command(key, 'rule.dataset.review:' + identity, payload, op)

    def approved(self, version, db=None):
        # 有事务的调用方与审核共享主锁，评估/发布不能穿过并发撤回。
        if db is not None:
            self.repo.lock(db, 'datasets')
        row = self.get(version, db)
        rows = self.repo.list('dataset', row['dataset_id'], db)
        latest = max((_verified(r, self.store.workspace) for r in rows), key=lambda r: r['revision'])
        if (row['id'] != latest['id'] or latest['status'] != 'approved'
            or datetime.fromisoformat(row['expires_at']) <= datetime.now(timezone.utc)):
            c.fail('RULE_DATASET_INACTIVE', '资料未批准、已变更、撤回或过期。', 409)
        confirmations = row.get('review_confirmations', {})
        declared = {REVIEW_ORIGIN: 'operator_attested', DELEGATED_ORIGIN: DELEGATED_ORIGIN}
        if (type(row.get('review_origin')) is not str or row.get('review_origin') not in declared
            or type(row.get('review_actor')) is not str or not row.get('review_actor')
            or row.get('external_independence') != declared.get(row.get('review_origin'))
            or type(confirmations) is not dict or set(confirmations) != {'confirm_origin', 'confirm_oracle', 'confirm_separation'}
            or not all(confirmations.get(k) is True for k in ('confirm_origin', 'confirm_oracle', 'confirm_separation'))):
            c.fail('RULE_DATASET_ATTESTATION', '批准资料缺少可回读的审核主体与声明。', 409)
        return row

    def evaluate_input(self, version, db=None):
        return self.approved(version, db)
