"""无模型静态反馈：已提交源码结果→待审核经验，审核与发布严格分离。

本域使用独立追加表，不伪造AI job，不把非AI记录塞进旧经验表。每次写入及
规则准入均重核同工作区run、快照原字节、配方/实现/结果摘要和准确引文。
prepare只接显式管理员事务；普通构造、GET和审核从不隐式建表或调用模型。
"""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import re
import uuid

from psycopg.types.json import Jsonb
from ...store import timestamp
from .. import contracts as c
from ..projects import SecurityProjects
from . import recipe_registry as recipes
from .contracts import text, texts
from .experience import _version_order
from .rule_repository import RuleRepository

TABLE = 'd9_product.security_static_feedback_records'
SCHEMA = 'security-static-feedback-experience/1'
FAMILY = re.compile(r'^sfx-[0-9a-f]{32}$')
VERSION = re.compile(r'^static:(sfx-[0-9a-f]{32}):([1-9][0-9]*)$')
CATEGORIES = {'false_positive': 'false_positive', 'missed_finding': 'model_gap',
    'model_gap': 'model_gap', 'risk_pattern': 'risk_pattern'}
STATUSES = {'pending', 'approved', 'rejected', 'withdrawn'}
# 仅准确新JS配方启用多源证据收口；旧Python反馈的字节/审核语义不自动迁移。
JS_FLOW_RECIPE = recipes.JS_FLOW_ID
# 新旧准确JS版本均执行相同多源引用校验，不能让新版绕过主观察匹配。
JS_FLOW_RECIPES = recipes.JS_FLOW_IDS
ROW_FIELDS = {'schema', 'id', 'experience_id', 'revision', 'previous_id', 'workspace', 'actor', 'created_at',
    'status', 'category', 'kind', 'title', 'explanation', 'conditions', 'exceptions', 'references', 'observation',
    'source', 'basis', 'scope', 'requested_recipe_id', 'requested_recipe_sha256', 'requested_engine_sha256',
    'rule_recipe_ids', 'origin', 'review_origin', 'review_actor', 'review_note', 'expires_at',
    'model_calls', 'rule_publication', 'confirmed_vulnerability', 'sha256'}


def prepare(db):
    """M先完成备份再显式调用；独立事务内核列/主键/追加权限，不改旧表。

    db必须是已获准管理员连接。函数不读取秘密、不启动数据库；事务失败由
    PostgreSQL回滚。复用已存在的准确表时仍核结构，不用IF NOT EXISTS掩盖冲突。
    """
    def value(row, key):
        return row[key] if isinstance(row, dict) else row[0]

    with db.transaction():
        db.execute("SET LOCAL lock_timeout='5s'")
        db.execute("SET LOCAL statement_timeout='15s'")
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended('security.static.feedback.schema.v1',0))")
        db.execute('CREATE TABLE IF NOT EXISTS ' + TABLE + ' ('
            'workspace text NOT NULL,id text NOT NULL,family text NOT NULL,revision integer NOT NULL CHECK(revision>=1),'
            'payload jsonb NOT NULL,payload_sha256 text NOT NULL,created_at text NOT NULL,'
            'PRIMARY KEY(workspace,id),UNIQUE(workspace,family,revision))')
        row = db.execute("SELECT json_object_agg(column_name,data_type) AS columns FROM information_schema.columns "
            "WHERE table_schema='d9_product' AND table_name='security_static_feedback_records'").fetchone()
        if value(row, 'columns') != {'workspace': 'text', 'id': 'text', 'family': 'text', 'revision': 'integer',
                'payload': 'jsonb', 'payload_sha256': 'text', 'created_at': 'text'}:
            raise RuntimeError('STATIC_FEEDBACK_SCHEMA_CONFLICT')
        row = db.execute("SELECT array_agg(a.attname::text ORDER BY k.ord) AS primary_columns FROM pg_constraint c "
            "JOIN LATERAL unnest(c.conkey) WITH ORDINALITY k(attnum,ord) ON true "
            "JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum "
            "WHERE c.conrelid='d9_product.security_static_feedback_records'::regclass AND c.contype='p'").fetchone()
        if value(row, 'primary_columns') != ['workspace', 'id']:
            raise RuntimeError('STATIC_FEEDBACK_PRIMARY_CONFLICT')
        row = db.execute("SELECT array_agg(a.attname::text ORDER BY k.ord) AS unique_columns FROM pg_constraint c "
            "JOIN LATERAL unnest(c.conkey) WITH ORDINALITY k(attnum,ord) ON true "
            "JOIN pg_attribute a ON a.attrelid=c.conrelid AND a.attnum=k.attnum "
            "WHERE c.conrelid='d9_product.security_static_feedback_records'::regclass AND c.contype='u' "
            "GROUP BY c.oid").fetchall()
        if [value(item, 'unique_columns') for item in row] != [['workspace', 'family', 'revision']]:
            raise RuntimeError('STATIC_FEEDBACK_REVISION_CONFLICT')
        db.execute('CREATE INDEX IF NOT EXISTS security_static_feedback_family_v1 ON ' + TABLE + '(workspace,family,revision)')
        db.execute('REVOKE ALL ON ' + TABLE + ' FROM PUBLIC')
        db.execute('REVOKE UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER ON ' + TABLE + ' FROM d9_console')
        db.execute('GRANT SELECT,INSERT ON ' + TABLE + ' TO d9_console')
        row = db.execute("SELECT has_table_privilege('d9_console',%s,'SELECT') AS can_select,"
            "has_table_privilege('d9_console',%s,'INSERT') AS can_insert,"
            "has_table_privilege('d9_console',%s,'UPDATE,DELETE,TRUNCATE') AS can_change", (TABLE, TABLE, TABLE)).fetchone()
        values = [row[key] for key in ('can_select', 'can_insert', 'can_change')] if isinstance(row, dict) else list(row)
        if values != [True, True, False]:
            raise RuntimeError('STATIC_FEEDBACK_PRIVILEGES_CONFLICT')
    return {'schema_ready': True, 'table': TABLE, 'old_tables_changed': False,
        'backup_required_before_call': True, 'restore_tested': False}


def _family(identity):
    if type(identity) is not str or not FAMILY.fullmatch(identity):
        c.fail('STATIC_FEEDBACK_ID', '静态反馈条目标识无效。')
    return identity


def _version(identity):
    found = VERSION.fullmatch(identity) if type(identity) is str else None
    if not found:
        c.fail('STATIC_FEEDBACK_VERSION', '需要带static:前缀的准确静态反馈版本。')
    return found[1], int(found[2])


def _record(value):
    """业务原件也闭合字段；数据库摘要不能给未知确认/发布字段补权威。"""
    c.fields(value, ROW_FIELDS)
    family, revision = _version(value['id'])
    if (value['schema'] != SCHEMA or value['experience_id'] != family or value['revision'] != revision
            or type(value['revision']) is not int or type(value['status']) is not str or value['status'] not in STATUSES
            or type(value['category']) is not str or value['category'] not in CATEGORIES or value['kind'] != CATEGORIES[value['category']]
            or value['origin'] != 'static_analysis_feedback' or type(value['model_calls']) is not int or value['model_calls'] != 0
            or value['rule_publication'] is not False or value['confirmed_vulnerability'] is not False
            or value['sha256'] != c.digest(c.encoded({key: item for key, item in value.items() if key != 'sha256'}))):
        c.fail('STATIC_FEEDBACK_RECORD', '静态反馈原件身份、来源或摘要不符。', 409)
    if (revision == 1 and value['previous_id'] is not None
            or revision > 1 and value['previous_id'] != 'static:' + family + ':' + str(revision - 1)):
        c.fail('STATIC_FEEDBACK_RECORD', '静态反馈前驱链不完整。', 409)
    return deepcopy(value)


class FeedbackRepository:
    """同一Store/工作区上的独立只追加Repository；不扩大旧AI kind或DDL权限。"""
    def __init__(self, store):
        self.store = store

    def ready(self, db=None):
        if db is None:
            with self.store.connect() as conn:
                return self.ready(conn)
        return bool(db.execute("SELECT to_regclass(%s) AS ref", (TABLE,)).fetchone()['ref'])

    def require(self, db):
        if not self.ready(db):
            c.fail('STATIC_FEEDBACK_SCHEMA', '静态反馈存储尚未显式准备；读取不会自动迁移。', 503)

    def lock(self, db, subject):
        self.require(db)
        db.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',
            ('static-feedback:' + self.store.workspace + ':' + subject,))

    def checked(self, row):
        value = _record(row['payload'])
        if (value['workspace'] != self.store.workspace or value['id'] != row['id']
                or value['experience_id'] != row['family'] or value['revision'] != row['revision']
                or c.digest(c.encoded(value)) != row['payload_sha256']):
            c.fail('STATIC_FEEDBACK_RECORD', '静态反馈数据库行与原件身份不符。', 409)
        return value

    def list(self, family=None, db=None):
        if family is not None:
            _family(family)
        if db is None:
            with self.store.connect() as conn:
                return self.list(family, conn)
        self.require(db)
        query = 'SELECT id,family,revision,payload,payload_sha256 FROM ' + TABLE + ' WHERE workspace=%s'
        args = [self.store.workspace]
        if family is not None:
            query += ' AND family=%s'; args.append(family)
        rows = db.execute(query + ' ORDER BY created_at,id LIMIT 5001', args).fetchall()
        if len(rows) > 5000:
            c.fail('STATIC_FEEDBACK_LIMIT', '静态反馈历史超过5000条，保留历史但不截断冒充完整。', 409)
        return [self.checked(row) for row in rows]

    def get(self, identity, db=None):
        _version(identity)
        if db is None:
            with self.store.connect() as conn:
                return self.get(identity, conn)
        self.require(db)
        row = db.execute('SELECT id,family,revision,payload,payload_sha256 FROM ' + TABLE
            + ' WHERE workspace=%s AND id=%s', (self.store.workspace, identity)).fetchone()
        if row is None:
            c.fail('STATIC_FEEDBACK_NOT_FOUND', '当前工作区没有该静态反馈版本。', 404)
        return self.checked(row)

    def insert(self, db, value):
        self.require(db); value = _record(value)
        if value['workspace'] != self.store.workspace:
            c.fail('STATIC_FEEDBACK_SCOPE', '不允许跨工作区追加静态反馈。', 409)
        db.execute('INSERT INTO ' + TABLE + '(workspace,id,family,revision,payload,payload_sha256,created_at) VALUES (%s,%s,%s,%s,%s,%s,%s)',
            (self.store.workspace, value['id'], value['experience_id'], value['revision'], Jsonb(value),
                c.digest(c.encoded(value)), value['created_at']))


class StaticFeedback:
    """消费真实已提交rule run，保留用户意见及限定范围，不把意见变成检测事实。"""
    def __init__(self, broker):
        self.broker, self.store, self.root = broker, broker.store, broker.root
        self.repo = FeedbackRepository(self.store)
        self.rules = RuleRepository(self.store)
        self.projects = SecurityProjects(self.root, self.store)

    def _source(self, identity, expected=None, db=None):
        if type(identity) is not str or not re.fullmatch(r'er-run-[0-9a-f]{32}', identity):
            c.fail('STATIC_FEEDBACK_SOURCE', '只接受已提交的源码规则run，不伪造AI来源。')
        run = self.rules.get('run', identity, db)
        if run.get('sha256') != c.digest(c.encoded({key: value for key, value in run.items() if key != 'sha256'})):
            c.fail('STATIC_FEEDBACK_SOURCE', '来源run制品自身摘要不闭合。', 409)
        if (run['workspace'] != self.store.workspace or expected is not None and run['sha256'] != expected
                or run['source_execution'] is not False or run['security_confirmation'] is not False
                or type(run['candidates']) is not list or type(run['gaps']) is not list):
            c.fail('STATIC_FEEDBACK_SOURCE', '来源结果的工作区、摘要或只读属性不符。', 409)
        c.sha(run['engine_sha256']); recipe = recipes.recipe(run['recipe_id'])
        if c.digest(c.encoded(recipe)) != run['recipe_sha256']:
            c.fail('STATIC_FEEDBACK_SOURCE', '来源配方准确字节已改变，旧结果不扩大适用范围。', 409)
        try:
            snapshot = self.projects.detail(run['snapshot_id'])['snapshot']
        except OSError:
            c.fail('STATIC_FEEDBACK_SOURCE', '来源源码原件当前不可读取，未使用缓存补齐。', 409)
        if (snapshot['workspace'] != self.store.workspace or snapshot['source_sha256'] != run['source_sha256']
                or snapshot['selection_sha256'] != run['selection_sha256'] or snapshot['project_id'] != run['project_id']):
            c.fail('STATIC_FEEDBACK_SOURCE', '来源run与登记源码快照不一致。', 409)
        source = {'kind': 'rule_run', 'id': identity, 'result_sha256': run['sha256'],
            'payload_sha256': c.digest(c.encoded(run)), 'recipe_id': run['recipe_id'],
            'recipe_sha256': run['recipe_sha256'], 'engine_sha256': run['engine_sha256'],
            'snapshot_id': snapshot['id'], 'project_id': snapshot['project_id'],
            'source_sha256': snapshot['source_sha256'], 'selection_sha256': snapshot['selection_sha256']}
        return run, snapshot, source, recipe

    def _target(self, identity, sha, source_recipe):
        if type(identity) is not str or not identity:
            c.fail('STATIC_FEEDBACK_RECIPE', '必须显式选择准确目标配方，不能回落默认方法。')
        c.sha(sha); target = recipes.recipe(identity)
        if c.digest(c.encoded(target)) != sha:
            c.fail('STATIC_FEEDBACK_RECIPE', '目标配方准确摘要变化，未切换其它方法。', 409)
        if (target['id'] != source_recipe['id'] or target['language'] != source_recipe['language']
                or _version_order(target['version']) < _version_order(source_recipe['version'])):
            c.fail('STATIC_FEEDBACK_RECIPE_SCOPE', '静态经验只接来源同机制、同语言的准确当前或更新版本。', 409)
        return target, recipes.identity(target)

    def _references(self, values, snapshot):
        if type(values) is not list or not 1 <= len(values) <= 8:
            c.fail('STATIC_FEEDBACK_REFERENCES', '需要1至8条准确源码引用。')
        files = {row['path']: row for row in snapshot['files']}; output, seen = [], set()
        for item in values:
            c.fields(item, {'path', 'source_sha256', 'start_line', 'end_line', 'start_byte', 'end_byte', 'quote'})
            c.relative_path(item['path']); c.sha(item['source_sha256'])
            source = files.get(item['path'])
            if source is None or source['sha256'] != item['source_sha256']:
                c.fail('STATIC_FEEDBACK_REFERENCE_SCOPE', '引用不属于当前来源快照准确字节。', 409)
            try:
                raw = self.projects.sources.read(snapshot['upload_id'], source)
            except OSError:
                c.fail('STATIC_FEEDBACK_REFERENCE_SOURCE', '来源引文原件当前不可读取。', 409)
            if len(raw) != source['bytes'] or c.digest(raw) != source['sha256']:
                c.fail('STATIC_FEEDBACK_REFERENCE_SOURCE', '源码原件发生变化，未用旧引文补齐。', 409)
            start, end, lo, hi = (item[key] for key in ('start_line', 'end_line', 'start_byte', 'end_byte'))
            if (any(type(value) is not int for value in (start, end, lo, hi)) or not 0 <= lo < hi <= len(raw)
                    or hi - lo > 2000 or start != raw[:lo].count(b'\n') + 1
                    or end != raw[:hi - 1].count(b'\n') + 1):
                c.fail('STATIC_FEEDBACK_REFERENCE_RANGE', '引用行/字节范围不闭合或超过2000字节。', 409)
            quote = text(item['quote'], 2000)
            if '[REDACTED]' in quote or quote.encode('utf8') != raw[lo:hi]:
                c.fail('STATIC_FEEDBACK_REFERENCE_QUOTE', '引文必须与原字节完全相同，遮盖或推测文本不是证据。', 409)
            signature = c.digest(c.encoded(item))
            if signature in seen:
                c.fail('STATIC_FEEDBACK_REFERENCES', '源码引用重复，不能重复计算证据。')
            seen.add(signature); output.append(deepcopy(item))
        return output

    def _observation(self, run, category, locator, references):
        c.fields(locator, {'kind', 'index'})
        expected = {'false_positive': 'candidate', 'risk_pattern': 'candidate', 'model_gap': 'gap', 'missed_finding': 'region'}[category]
        if locator['kind'] != expected:
            c.fail('STATIC_FEEDBACK_LOCATOR', '反馈类别与来源候选/缺口/源码区段不相容。', 409)
        if expected == 'region':
            if locator['index'] is not None:
                c.fail('STATIC_FEEDBACK_LOCATOR', '源码区段意见不借用候选或缺口索引。')
            for hit in run['candidates']:
                if any(_overlap(hit, ref) for ref in references):
                    c.fail('STATIC_FEEDBACK_NOT_MISSED', '所选区段已有候选，不能记录成漏项意见。', 409)
            return {'kind': 'region', 'index': None, 'item_sha256': None,
                'statement': 'user_nominated_missing_finding_not_independently_proven'}
        collection = run['candidates' if expected == 'candidate' else 'gaps']; index = locator['index']
        if type(index) is not int or not 0 <= index < len(collection):
            c.fail('STATIC_FEEDBACK_LOCATOR', '来源候选/缺口索引不存在。', 409)
        item = collection[index]
        if type(item.get('start_line')) is not int or type(item.get('end_line', item.get('start_line'))) is not int:
            c.fail('STATIC_FEEDBACK_LOCATOR', '来源观察缺少准确位置，不能用任选片段补定位。', 409)
        if (item['start_line'] < 1 or item.get('end_line', item['start_line']) < item['start_line']
                or type(item.get('source_sha256')) is not str
                or not any(_overlap(item, ref) and item['source_sha256'] == ref['source_sha256'] for ref in references)):
            c.fail('STATIC_FEEDBACK_REFERENCE_SCOPE', '准确引用没有覆盖所选来源候选或缺口。', 409)
        if run['recipe_id'] in JS_FLOW_RECIPES:
            # 同一快照有文件，不代表该文件参与本候选；多源意见只能消费原结果的准确链路。
            # 先保主观察定位，再核每份引文与实际证据逐字节跨度相等，不用标签补跨文件关系。
            points = _observation_points(item)
            if (not any(_same_source_point(item, ref) for ref in references)
                    or any(not any(_same_source_point(point, ref) for point in points) for ref in references)):
                c.fail('STATIC_FEEDBACK_REFERENCE_SCOPE', 'JS反馈引文须对应所选观察及其已保存的准确跨文件证据。', 409)
        return {'kind': expected, 'index': index, 'item_sha256': c.digest(c.encoded(item)),
            'statement': 'static_result_related_feedback_not_new_detector_verdict'}

    def _recheck(self, row, db=None):
        row = _record(row)
        if row['workspace'] != self.store.workspace:
            c.fail('STATIC_FEEDBACK_SCOPE', '静态反馈不属于当前工作区。', 409)
        run, snapshot, source, source_recipe = self._source(row['source']['id'], row['source']['result_sha256'], db)
        if source != row['source']:
            c.fail('STATIC_FEEDBACK_SOURCE', '来源版本、实现或结果摘要与原反馈不一致。', 409)
        refs = self._references(row['references'], snapshot)
        observed = self._observation(run, row['category'], {'kind': row['observation']['kind'],
            'index': row['observation']['index']}, refs)
        if observed != row['observation']:
            c.fail('STATIC_FEEDBACK_SOURCE', '原观察定位已改变。', 409)
        target, engine = self._target(row['requested_recipe_id'], row['requested_recipe_sha256'], source_recipe)
        if engine != row['requested_engine_sha256']:
            c.fail('STATIC_FEEDBACK_RECIPE', '目标方法实现已改变，需新版本复核，未复用旧批准。', 409)
        basis = {'workspace': self.store.workspace, 'snapshot_id': source['snapshot_id'], 'project_id': source['project_id'],
            'source_run_id': source['id'], 'source_result_sha256': source['result_sha256'], 'source_sha256': source['source_sha256'],
            'recipe_id': source['recipe_id'], 'recipe_sha256': source['recipe_sha256'], 'engine_sha256': source['engine_sha256']}
        if row['basis'] != basis or row['scope'] != {'languages': [target['language']], 'runtime_versions': 'declared_not_deployment_verified'}:
            c.fail('STATIC_FEEDBACK_SCOPE', '经验适用范围与准确来源/配方不一致。', 409)
        return row, target

    def propose(self, payload, key):
        """用户确认后追加pending；不继承已有批准，不发AI、不发布或创建规则。"""
        c.fields(payload, {'source_run_id', 'expected_source_sha256', 'category', 'locator', 'references',
            'title', 'explanation', 'conditions', 'exceptions', 'target_recipe_id',
            'expected_target_recipe_sha256', 'confirm_proposal'})
        if payload['confirm_proposal'] is not True:
            c.fail('STATIC_FEEDBACK_CONFIRM', '创建静态经验提案需要明确确认。', 409)
        category = payload['category']
        if type(category) is not str or category not in CATEGORIES:
            c.fail('STATIC_FEEDBACK_CATEGORY', '反馈类别无效。')
        c.sha(payload['expected_source_sha256'])
        if type(payload['source_run_id']) is not str or not re.fullmatch(r'er-run-[0-9a-f]{32}', payload['source_run_id']):
            c.fail('STATIC_FEEDBACK_SOURCE', '需要真实已提交规则run标识。')
        title = c.text(payload['title'], 160, '经验标题'); explanation = text(payload['explanation'], 4000)
        conditions, exceptions = texts(payload['conditions']), texts(payload['exceptions'])
        def op(db):
            self.repo.lock(db, 'source:' + payload['source_run_id'])
            run, snapshot, source, source_recipe = self._source(payload['source_run_id'], payload['expected_source_sha256'], db)
            target, engine = self._target(payload['target_recipe_id'], payload['expected_target_recipe_sha256'], source_recipe)
            refs = self._references(payload['references'], snapshot)
            observation = self._observation(run, category, payload['locator'], refs)
            semantic = {'source': source, 'category': category, 'observation': observation,
                'references': refs, 'target': payload['target_recipe_id']}
            for prior in self.repo.list(db=db):
                if all(prior[name] == semantic[name] for name in ('source', 'category', 'observation', 'references')) and prior['requested_recipe_id'] == semantic['target']:
                    c.fail('STATIC_FEEDBACK_EXISTS', '同一来源观察及目标已有反馈，请读取原历史，不重复制造提案。', 409)
            family = 'sfx-' + uuid.uuid4().hex
            row = {'schema': SCHEMA, 'id': 'static:' + family + ':1', 'experience_id': family, 'revision': 1,
                'previous_id': None, 'workspace': self.store.workspace, 'actor': self.store.actor, 'created_at': timestamp(),
                'status': 'pending', 'category': category, 'kind': CATEGORIES[category], 'title': title,
                'explanation': explanation, 'conditions': conditions, 'exceptions': exceptions, 'references': refs,
                'observation': observation, 'source': source,
                'basis': {'workspace': self.store.workspace, 'snapshot_id': snapshot['id'], 'project_id': snapshot['project_id'],
                    'source_run_id': run['id'], 'source_result_sha256': run['sha256'], 'source_sha256': snapshot['source_sha256'],
                    'recipe_id': run['recipe_id'], 'recipe_sha256': run['recipe_sha256'], 'engine_sha256': run['engine_sha256']},
                'scope': {'languages': [target['language']], 'runtime_versions': 'declared_not_deployment_verified'},
                'requested_recipe_id': payload['target_recipe_id'], 'requested_recipe_sha256': c.digest(c.encoded(target)),
                'requested_engine_sha256': engine, 'rule_recipe_ids': [], 'origin': 'static_analysis_feedback',
                'review_origin': None, 'review_actor': None, 'review_note': None, 'expires_at': None,
                'model_calls': 0, 'rule_publication': False, 'confirmed_vulnerability': False}
            row['sha256'] = c.digest(c.encoded(row)); self.repo.insert(db, row); return row
        return self.store.command(key, 'static-feedback.propose', payload, op)

    def review(self, family, payload, key):
        """审核追加版本且重新核源；approved只授予该意见用途，不等于发布或确认。"""
        _family(family)
        c.fields(payload, {'expected_previous_id', 'status', 'days', 'note', 'origin', 'recipe_ids'})
        if type(payload['status']) is not str or payload['status'] not in {'approved', 'rejected', 'withdrawn'}:
            c.fail('STATIC_FEEDBACK_STATUS', '静态反馈仅支持明确批准、否决或撤回。')
        if type(payload['days']) is not int or not 1 <= payload['days'] <= 90:
            c.fail('STATIC_FEEDBACK_EXPIRY', '有效期必须为1至90天。')
        if type(payload['origin']) is not str or payload['origin'] not in {'operator', 'delegated_source_review'}:
            c.fail('STATIC_FEEDBACK_REVIEW_ORIGIN', '必须明确操作员或受托源码复核来源。')
        note = text(payload['note'], 4000)
        def op(db):
            self.repo.lock(db, family); rows = self.repo.list(family, db)
            if not rows:
                c.fail('STATIC_FEEDBACK_NOT_FOUND', '当前工作区没有此静态反馈。', 404)
            prior = max(rows, key=lambda item: item['revision'])
            if prior['id'] != payload['expected_previous_id']:
                c.fail('STATIC_FEEDBACK_CONFLICT', '静态反馈已有新版本，未覆盖旧审核。', 409)
            prior = _record(prior)
            status = payload['status']
            allowed = {'pending': {'approved', 'rejected'}, 'rejected': {'approved'}, 'approved': {'withdrawn'}, 'withdrawn': set()}
            if status not in allowed[prior['status']]:
                c.fail('STATIC_FEEDBACK_TRANSITION', '该状态不允许静默重新批准或覆盖。', 409)
            scope = [prior['requested_recipe_id']] if status == 'approved' else []
            if payload['recipe_ids'] != scope or type(payload['recipe_ids']) is not list:
                c.fail('STATIC_FEEDBACK_RECIPE_SCOPE', '审核必须明确只接请求的准确配方，非批准时不得附加范围。', 409)
            if status == 'approved':
                prior, _ = self._recheck(prior, db)
            row = {**deepcopy(prior), 'id': 'static:' + family + ':' + str(prior['revision'] + 1),
                'revision': prior['revision'] + 1, 'previous_id': prior['id'], 'created_at': timestamp(),
                'actor': self.store.actor, 'status': status, 'review_origin': payload['origin'],
                'review_actor': self.store.actor, 'review_note': note, 'rule_recipe_ids': scope,
                'expires_at': (datetime.now(timezone.utc) + timedelta(days=payload['days'])).isoformat()
                    if status == 'approved' else prior['expires_at']}
            row.pop('sha256'); row['sha256'] = c.digest(c.encoded(row)); self.repo.insert(db, row); return row
        return self.store.command(key, 'static-feedback.review:' + family, payload, op)

    def active(self, version, db=None, recipe=None):
        """供RuleLifecycle显式static:分派；不是旧AI经验或自动发布许可。"""
        family, _ = _version(version)
        if db is None:
            with self.store.connect() as conn:
                return self.active(version, conn, recipe)
        self.repo.lock(db, family); row = self.repo.get(version, db)
        latest = max(self.repo.list(family, db), key=lambda item: item['revision'])
        try:
            expiry = datetime.fromisoformat(row['expires_at'])
            valid = expiry.tzinfo is not None and expiry > datetime.now(timezone.utc)
        except (TypeError, ValueError):
            valid = False
        if latest['id'] != version or row['status'] != 'approved' or not valid:
            c.fail('STATIC_FEEDBACK_INACTIVE', '静态经验不是当前仍批准、未过期的准确版本。', 409)
        row, target = self._recheck(row, db)
        if row['kind'] != 'risk_pattern':
            c.fail('STATIC_FEEDBACK_RECIPE_SCOPE', '误报、漏项或模型缺口意见不自动变成风险检测规则。', 409)
        if (recipe is None or recipes.full_id(recipe) != row['requested_recipe_id']
                or c.digest(c.encoded(recipe)) != row['requested_recipe_sha256'] or recipe != target
                or row['rule_recipe_ids'] != [row['requested_recipe_id']]):
            c.fail('STATIC_FEEDBACK_RECIPE_SCOPE', '静态经验未明确批准此准确配方。', 409)
        return row

    def history(self):
        """未准备返回明确空视图；状态投影只读，不改原审批或掩盖来源失效。"""
        if not self.repo.ready():
            return {'schema': 'security-static-feedback-view/1', 'schema_ready': False, 'items': [], 'history': []}
        rows = self.repo.list(); latest = {}
        for row in rows:
            if row['experience_id'] not in latest or row['revision'] > latest[row['experience_id']]['revision']:
                latest[row['experience_id']] = row
        items = []
        for original in latest.values():
            row = deepcopy(original); row['effective_status'] = row['status']; row['rule_eligible'] = False
            if row['status'] == 'approved':
                try:
                    expiry = datetime.fromisoformat(row['expires_at'])
                    if expiry.tzinfo is None or expiry <= datetime.now(timezone.utc):
                        row['effective_status'] = 'expired'
                    else:
                        self._recheck(original)
                        row['rule_eligible'] = row['kind'] == 'risk_pattern' and row['rule_recipe_ids'] == [row['requested_recipe_id']]
                except (c.StoreError, OSError, ValueError, TypeError):
                    row['effective_status'] = 'source_inactive'
            items.append(row)
        return {'schema': 'security-static-feedback-view/1', 'schema_ready': True, 'items': items, 'history': rows,
            'notice': '静态反馈是有来源的待审核经验；审核不改变原候选，不是新AI结果、确认漏洞或发布许可。'}

    def get(self, family):
        _family(family)
        rows = self.repo.list(family)
        if not rows:
            c.fail('STATIC_FEEDBACK_NOT_FOUND', '当前工作区没有此静态反馈。', 404)
        return {'current': max(rows, key=lambda row: row['revision']), 'history': rows, 'schema_ready': True}

    def region(self, identity, payload):
        """用户编辑行号后的只读原件预览；不保存反馈、不生成漏项事实或调用AI。"""
        c.fields(payload, {'expected_source_sha256', 'path', 'start_line', 'end_line'})
        c.sha(payload['expected_source_sha256']); c.relative_path(payload['path'])
        start, end = payload['start_line'], payload['end_line']
        if type(start) is not int or type(end) is not int or not 1 <= start <= end or end - start + 1 > 20:
            c.fail('STATIC_FEEDBACK_REFERENCE_RANGE', '预览必须是1至20行的准确区段。')
        run, snapshot, _, _ = self._source(identity, payload['expected_source_sha256'])
        covered = {row['path'] for row in run.get('coverage', []) if row.get('state') in {'complete', 'partial'}}
        files = {row['path']: row for row in snapshot['files']}; entry = files.get(payload['path'])
        if entry is None or entry['path'] not in covered:
            c.fail('STATIC_FEEDBACK_REFERENCE_SCOPE', '区段不属于本来源已分析的源码文件。', 409)
        try:
            raw = self.projects.sources.read(snapshot['upload_id'], entry); lines = raw.splitlines(keepends=True)
            if end > len(lines):
                c.fail('STATIC_FEEDBACK_REFERENCE_RANGE', '所选区段超过原文件实际行数。')
            lo, hi = sum(map(len, lines[:start - 1])), sum(map(len, lines[:end]))
            if not 0 < hi - lo <= 2000:
                c.fail('STATIC_FEEDBACK_REFERENCE_RANGE', '原始预览区段超过2000字节或为空。')
            quote = raw[lo:hi].decode('utf8')
        except (OSError, UnicodeError):
            c.fail('STATIC_FEEDBACK_REFERENCE_SOURCE', '源码区段不可读取或不是准确UTF-8，未猜测解码。', 409)
        ref = {'path': entry['path'], 'source_sha256': entry['sha256'], 'start_line': start,
            'end_line': end, 'start_byte': lo, 'end_byte': hi, 'quote': quote}
        self._references([ref], snapshot)
        overlaps = any(_overlap(hit, ref) for hit in run['candidates'])
        return {'source_run_id': run['id'], 'source_sha256': run['sha256'],
            'locator': {'kind': 'region', 'index': None}, 'references': [ref],
            'label': '源码区段意见（不是漏项证明） · ' + entry['path'] + ':' + str(start) + '-' + str(end),
            'suggested_kind': 'missed_finding', 'categories': [] if overlaps else ['missed_finding'],
            'eligible_for_missed_finding': not overlaps,
            'notice': '仅预览原字节；已有候选区段不能称漏项，源码位置存在也不证明漏项或风险语义。'}

    def options(self, identity):
        """平台从原件派生选择项及准确引文，不让UI根据任意标题猜源码位置。"""
        run, snapshot, source, source_recipe = self._source(identity)
        items, unavailable = [], []
        files = {row['path']: row for row in snapshot['files']}
        for kind, collection, categories in (('candidate', run['candidates'], ['risk_pattern', 'false_positive']),
                ('gap', run['gaps'], ['model_gap'])):
            for index, original in enumerate(collection):
                point = original; entry = files.get(point.get('path'))
                if entry is None or type(point.get('start_line')) is not int:
                    unavailable.append({'locator': {'kind': kind, 'index': index}, 'reason': 'no_exact_source_position'})
                    continue
                raw = self.projects.sources.read(snapshot['upload_id'], entry)
                lines = raw.splitlines(keepends=True); start = point['start_line']; end = point.get('end_line', start)
                if not 1 <= start <= end <= len(lines):
                    continue
                lo = point.get('start_byte', sum(map(len, lines[:start - 1])))
                hi = point.get('end_byte', sum(map(len, lines[:end])))
                if not 0 <= lo < hi <= len(raw) or hi - lo > 2000:
                    continue
                try:
                    quote = raw[lo:hi].decode('utf8')
                    ref = {'path': entry['path'], 'source_sha256': entry['sha256'], 'start_line': start,
                        'end_line': raw[:hi - 1].count(b'\n') + 1, 'start_byte': lo, 'end_byte': hi, 'quote': quote}
                    self._references([ref], snapshot)
                except (UnicodeError, c.StoreError):
                    continue
                references = [ref]
                if run['recipe_id'] in JS_FLOW_RECIPES:
                    # E的证据链仍是只读来源；读取失败或超限有明确出口，不能制造第九份引用。
                    references, omitted = self._js_references(original, snapshot, ref)
                    if omitted:
                        unavailable.append({'locator': {'kind': kind, 'index': index},
                            'reason': 'cross_file_references_partial', 'omitted_points': omitted})
                items.append({'locator': {'kind': kind, 'index': index}, 'references': references,
                    'label': ('候选' if kind == 'candidate' else '方法缺口') + ' · ' + entry['path'] + ':' + str(start),
                    'suggested_kind': categories[0], 'categories': categories})
        # 区段意见的起点来自已分析文件原字节；只是可编辑的引用起点，不声称首行有漏项。
        for covered in run.get('coverage', []):
            if covered.get('state') not in {'complete', 'partial'} or covered.get('path') not in files:
                continue
            entry = files[covered['path']]; raw = self.projects.sources.read(snapshot['upload_id'], entry)
            lines = raw.splitlines(keepends=True)
            if not lines or not 0 < len(lines[0]) <= 2000:
                continue
            try:
                ref = {'path': entry['path'], 'source_sha256': entry['sha256'], 'start_line': 1, 'end_line': 1,
                    'start_byte': 0, 'end_byte': len(lines[0]), 'quote': lines[0].decode('utf8')}
                self._references([ref], snapshot)
                self._observation(run, 'missed_finding', {'kind': 'region', 'index': None}, [ref])
            except (UnicodeError, c.StoreError):
                continue
            items.append({'locator': {'kind': 'region', 'index': None}, 'references': [ref],
                'label': '源码区段意见起点（不是漏项证明） · ' + entry['path'] + ':1',
                'suggested_kind': 'missed_finding', 'categories': ['missed_finding']})
            if sum(row['locator']['kind'] == 'region' for row in items) >= 32:
                break
        targets = []
        for option in recipes.catalog():
            if not option['ready']:
                continue
            value = option['recipe']
            if (value['id'] == source_recipe['id'] and value['language'] == source_recipe['language']
                    and _version_order(value['version']) >= _version_order(source_recipe['version'])):
                targets.append({'id': option['id'], 'recipe_sha256': option['recipe_sha256']})
        return {'schema': 'security-static-feedback-options/1', 'schema_ready': self.repo.ready(),
            'source_run_id': run['id'], 'source_sha256': run['sha256'], 'source': source,
            'items': items, 'unavailable': unavailable, 'target_recipes': targets,
            'notice': '平台已核实际源码位置；反馈语义由用户复核，引用存在不证明误报、漏项或漏洞成立。'}

    def _js_references(self, item, snapshot, primary):
        """把JS结果真实多文件原位投影成最多8份引文；不执行分析或读取快照外路径。

        主观察先保留，再逐项读取证据字节。只接受有精确行/字节/hash的平面证据点；
        丢失、位置不闭合、不可读或超限均计入omitted，界面不能把部分引文当完整链。
        """
        files = {row['path']: row for row in snapshot['files']}
        evidence = item.get('evidence', [])
        omitted = (sum(type(point) is not dict for point in evidence[:128]) + max(0, len(evidence) - 128)
            if type(evidence) is list else 1)
        output = [primary]
        for point in _observation_points(item)[1:]:
            if any(_same_source_point(point, previous) for previous in output):
                continue
            path = point.get('path')
            entry = files.get(path) if type(path) is str else None
            if entry is None or point.get('source_sha256') != entry['sha256'] or len(output) >= 8:
                omitted += 1; continue
            fields = ('start_line', 'end_line', 'start_byte', 'end_byte')
            if any(type(point.get(name)) is not int for name in fields):
                omitted += 1; continue
            lo, hi = point['start_byte'], point['end_byte']
            try:
                raw = self.projects.sources.read(snapshot['upload_id'], entry)
                if not 0 <= lo < hi <= len(raw) or hi - lo > 2000:
                    omitted += 1; continue
                reference = {name: point[name] for name in ('path', 'source_sha256', *fields)}
                reference['quote'] = raw[lo:hi].decode('utf8')
                self._references([reference], snapshot)
            except (OSError, UnicodeError, c.StoreError):
                omitted += 1; continue
            output.append(reference)
        return output, omitted


def _observation_points(item):
    """只读现有观察和E提供的平面证据；模型名、声明和项目图不是替代引文。"""
    evidence = item.get('evidence', [])
    # 单观察最多读取128个源点，超出部分由选项投影明确计数，不因反馈读取放大项目预算。
    return [item, *(point for point in evidence[:128] if type(point) is dict)] if type(evidence) is list else [item]


def _same_source_point(point, reference):
    """位置必须同原件、同精确跨度；行号相交不足以证明是跨文件链中的那一步。"""
    fields = ('path', 'source_sha256', 'start_line', 'end_line', 'start_byte', 'end_byte')
    return (all(type(point.get(name)) is int for name in fields[2:])
        and all(name in point and point[name] == reference.get(name) for name in fields))


def _overlap(point, reference):
    if point.get('path') != reference['path']:
        return False
    start, end = point.get('start_line'), point.get('end_line', point.get('start_line'))
    # 未知范围不能被过滤成不存在，但它也不能作为模型gap准确引用的替代。
    return type(start) is not int or type(end) is not int or start <= reference['end_line'] and end >= reference['start_line']


def routes(handler, parts, key, broker):
    """由root主路由显式委托；GET纯读取，POST仅本域提案/审核，无模型或发布分支。"""
    service = StaticFeedback(broker); method = handler.command
    if method == 'GET' and not parts:
        value = service.history()
    elif method == 'GET' and len(parts) == 3 and parts[0] == 'runs' and parts[2] == 'options':
        value = service.options(parts[1])
    elif method == 'GET' and len(parts) == 1:
        value = service.get(parts[0])
    elif method == 'POST' and not parts:
        value = service.propose(handler.read_body(maximum=32768), key)
    elif method == 'POST' and len(parts) == 3 and parts[0] == 'runs' and parts[2] == 'region':
        value = service.region(parts[1], handler.read_body(maximum=8192))
    elif method == 'POST' and len(parts) == 2 and parts[1] == 'review':
        value = service.review(parts[0], handler.read_body(maximum=8192), key)
    else:
        c.fail('STATIC_FEEDBACK_ROUTE', '静态反馈只接受已登记的读取、提案或审核接口。', 405)
    handler.send_json(200, value)
    return True
