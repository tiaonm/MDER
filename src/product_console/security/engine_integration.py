"""M侧引擎交接与证据视图：复用已验读取器，不运行E代码或隐式派发任务。"""
from copy import deepcopy
from pathlib import Path
import json
import re

from . import contracts as c, native_tool, task_records
from .project_analysis import ProjectAnalysisViews
from .findings import Findings
from .adapters.osv import strict_json
from ..local_projects import ordinary, save_new
from ..store import timestamp

CONTRACT = 'security-engine-platform-bridge/1'
HANDOFF_ID = re.compile(r'eh-[0-9a-f]{64}')
BASE = '/api/security/v1'


def selected_task(query):
    """只接受一个精确任务筛选；失败运行不能被静默换成最近成功运行。"""
    if not query:
        return None
    if (set(query) != {'run'} or type(query['run']) is not list or len(query['run']) != 1
            or type(query['run'][0]) is not str or not task_records.ID.fullmatch(query['run'][0])):
        c.fail('ENGINE_RUN_QUERY', '只接受一个准确的原生任务标识。')
    return query['run'][0]


class EngineIntegration:
    """平台应用层；项目事实/规则判断全部来自原生已提交工件，不重新实现算法。"""

    def __init__(self, manager, projects, broker=None):
        self.manager, self.projects, self.broker = manager, projects, broker
        self.views = ProjectAnalysisViews(manager, projects)

    def _folder(self, identity):
        if type(identity) is not str or not HANDOFF_ID.fullmatch(identity):
            c.fail('ENGINE_HANDOFF_ID', '引擎交接标识无效。')
        # 路径由认证工作区摘要和服务端标识构成，不采纳请求中的宿主路径。
        scope = c.digest(self.manager.store.workspace.encode('utf8'))
        return ordinary(Path(self.manager.root) / 'runtime/security/engine-handoffs/v1' / scope / identity)

    def view(self, snapshot_id, task_id=None):
        """列出旧任务并精确选择正常结果，已失败/旧格式/未交接状态始终单独可见。"""
        detail = self.projects.detail(snapshot_id, verify_sources=False)
        snapshot = detail['snapshot']
        if task_id is not None and (type(task_id) is not str or not task_records.ID.fullmatch(task_id)):
            c.fail('ENGINE_RUN_QUERY', '原生任务标识无效。')
        rows = self.views.runs(snapshot_id)
        if len(rows) > 50:
            c.fail('ENGINE_RUN_LIMIT', '原生任务超过读取上限，未截断冒充完整。', 409)
        if task_id is not None and task_id not in {r['id'] for r in rows}:
            c.fail('ENGINE_RUN_SCOPE', '此任务不属于当前工作区和源码快照。', 404)
        installed = native_tool.inspect(self.manager.root)
        method = ({k: installed.get(k) for k in ('rule_pack', 'composition_sha256', 'rule_pack_sha256',
                  'model_pack_sha256', 'admission')} | {'adapter_version': native_tool.pack_version(installed['rule_pack'])[0]}
                  if installed.get('ready') else None)
        runs, chosen, analysis, request, state = [], None, None, None, None
        for row in rows:
            req = row['request']; status = self.manager.detail(row['id']); spec = req['specification']
            item = {'id': row['id'], 'status': status['observed_status'], 'usable': False,
                    'rule_pack': spec.get('rule_pack'), 'composition_sha256': spec.get('composition_sha256'),
                    'rule_pack_sha256': spec.get('rule_pack_sha256'), 'model_pack_sha256': spec.get('model_pack_sha256'),
                    'adapter_version': spec.get('adapter_version'), 'cleanup_state': status.get('cleanup_state'),
                    'exit_confirmed': status.get('exit_confirmed'), 'cancel_requested': status.get('cancel_requested'),
                    'notice': '历史任务保留；未将失败、取消、旧格式或未知材料解释为零问题。'}
            want = row['id'] == task_id if task_id is not None else chosen is None
            if want:
                try:
                    data, checked_request, checked_state = self.views.load(snapshot_id, row['id'])
                    item.update(usable=True, notice='原生原件及目标绑定已核对；静态候选不是已确认漏洞。')
                    analysis, request, state = data, checked_request, checked_state
                    chosen = item
                except (c.StoreError, ValueError, OSError, KeyError, TypeError) as exc:
                    item['material_error'] = getattr(exc, 'code', type(exc).__name__)
                    if task_id is not None:
                        chosen = item
            runs.append(item)
        selected_id = chosen['id'] if chosen else task_id
        if request is not None and request['specification'].get('engine_revision') is not None:
            # 按选中运行的显式版本展示/准备；不让I2证据旁边出现D112执行模板。
            revision = request['specification']['engine_revision']
            installed = native_tool.inspect(self.manager.root, revision)
            method = ({k: installed.get(k) for k in ('rule_pack','composition_sha256','rule_pack_sha256','model_pack_sha256','admission')}
                | {'adapter_version': native_tool.pack_version(installed['rule_pack'])[0], 'engine_revision': revision}
                if installed.get('ready') else None)
        current = bool(analysis and installed.get('ready') and installed.get('composition_sha256') == analysis['composition_sha256'])
        if method is not None:
            method['current_method'] = current
        basis = ({k: analysis[k] for k in ('workspace', 'snapshot_id', 'project_id', 'input_sha256',
                 'composition_sha256', 'rule_pack_sha256', 'model_pack_sha256')} if analysis else None)
        # 从已核规范化原件取有限预览；完整问题/原输出仍走既有Findings与下载入口。
        evidence, candidates = [], []
        if analysis:
            result = Findings(self.manager, self.projects).read_json(state, 'result.json', 64 * 1024 * 1024)
            chosen['result_sha256'] = state['artifacts']['result.json']['sha256']
            for name in ('request.json', 'result.json', 'stdout.json', 'composition-manifest.json', 'rulepack-manifest.json', 'modelpack-manifest.json'):
                if name in state['artifacts']:
                    evidence.append({'artifact': name, **state['artifacts'][name],
                                     'download_url': f'{BASE}/tasks/{selected_id}/artifacts/{name}'})
            chosen['artifacts'] = evidence
            for i, r in enumerate(result.get('observations', [])[:25]):
                candidates.append({k: deepcopy(r.get(k)) for k in
                    ('id', 'rule_id', 'summary', 'severity', 'source', 'start', 'end', 'input_location', 'sink_location', 'reason', 'repair')}
                    | {'normalized_pointer': '/observations/' + str(i), 'review_required': True,
                       'result_sha256': state['artifacts']['result.json']['sha256'],
                       'evidence_url': f'{BASE}/projects/{snapshot_id}/engine-integration/runs/{selected_id}/candidates/{r["id"]}'})
        experience = {'schema': 'security-engine-experience-handoff/1', 'items': [], 'status': 'not_prepared',
                      'notice': '经验适配未读取，不用空列表宣称没有经验。'}
        if self.broker is not None:
            from .engine_experience import EngineExperienceView
            experience = EngineExperienceView(self.broker).view(snapshot_id, selected_id)
        evaluation = {'state': 'independent_materials_required', 'production_eligible': False,
                      'notice': '开发回归资料不作独立保留集；需准确来源、同机制正负例、可靠预期及真实覆盖。',
                      'preview_url': f'{BASE}/projects/{snapshot_id}/engine-integration/evaluation-preview'}
        from .engine_evaluation_library import material_catalog
        evaluation.update(material_catalog(self.manager.root, self.manager.store.workspace))
        from .engine_handoffs import handoff_catalog
        increments = handoff_catalog(self.manager.root)
        value = {'schema': 'security-engine-integration-view/1', 'contract': CONTRACT,
                 'snapshot_id': snapshot_id, 'task_id': selected_id, 'available': analysis is not None,
                 'method': method, 'runs': runs, 'selected_run': chosen, 'basis': basis,
                 'current_method': current,
                 'coverage': analysis.get('coverage') if analysis else None,
                 'counts': {k: len(analysis[k]) for k in ('files', 'functions', 'imports', 'calls', 'gaps', 'plans', 'contexts')} if analysis else None,
                 'gaps': deepcopy(analysis['gaps'][:50]) if analysis else [],
                 'gaps_total': len(analysis['gaps']) if analysis else None,
                 'gap_preview_truncated': bool(analysis and len(analysis['gaps']) > 50),
                 'limitations': analysis.get('limitations', []) if analysis else [],
                 'candidates': candidates, 'evidence': evidence, 'experience': experience, 'evaluation': evaluation,
                 'increments': increments,
                 'handoff_status': 'E增量原件已接收并核身份；原生验收待完成，当前登记方法保持不变。' if increments else
                    '尚无登记的E新增量；当前方法可用不表示新能力已交接。',
                 'links': {'analysis': f'{BASE}/projects/{snapshot_id}/analysis',
                           'findings': f'{BASE}/projects/{snapshot_id}/findings' + ('?run=' + selected_id if selected_id else '')},
                 'dispatch_allowed': False, 'target_execution': False, 'model_calls': 0,
                 'notice': '此页只读当前已登记方法和准确历史；E新增量须另核身份和效果，不继承旧成绩。'}
        # 哈希绑定选择/原件和经验版本，不绑定每次读取的墙钟时间；到期或撤回改变准入集合即失效。
        identity = {'snapshot': {k: snapshot[k] for k in ('id', 'source_sha256', 'selection_sha256')},
                    'task_id': selected_id, 'basis': basis, 'method': method, 'selected_run': chosen,
                    'experience_items': experience.get('items', []), 'evidence': evidence, 'increments': increments}
        value['view_sha256'] = c.digest(c.encoded(identity))
        return value

    def prepare(self, snapshot_id, payload, key):
        """显式准备不可变交接包；输出真实执行入口模板，但绝不调用admit或运行算法。"""
        c.fields(payload, {'schema', 'task_id', 'expected_view_sha256'})
        c.schema(payload['schema'], 'security-engine-integration-prepare/1')
        view = self.view(snapshot_id, payload['task_id'])
        if payload['expected_view_sha256'] != view['view_sha256']:
            c.fail('ENGINE_VIEW_CHANGED', '来源、方法、任务或获准经验已变化，请刷新后确认。', 409)
        detail = self.projects.detail(snapshot_id)
        revision = view.get('method', {}).get('engine_revision') if view.get('method') else None
        readiness = (self.manager.native.readiness(snapshot_id, engine_revision=revision) if revision is not None
                     else self.manager.native.readiness(snapshot_id))
        plan = readiness.get('selection'); template = None
        if readiness.get('ready') and plan:
            spec = plan['specification']
            template = {'schema': 'security-native-run-request/v1', 'snapshot_id': snapshot_id,
                        'expected_plan_sha256': readiness['expected_plan_sha256'],
                        'expected_selection_sha256': readiness['expected_selection_sha256'],
                        'expected_composition_sha256': spec['composition_sha256'], 'selected_rules': spec['selected_rules'],
                        'local_confirmed': False, 'engines': ['native-sast']}
            if revision is not None:
                template.update(schema='security-native-run-request/v2', engine_revision=revision)
        # 幂等命令只保存本次准备，不建立执行任务、模型请求或新的准入指针。
        def operation(db):
            # 事务内再核一次来源/经验，避免审核撤回与准备操作之间借用过时集合。
            if self.view(snapshot_id, payload['task_id'])['view_sha256'] != view['view_sha256']:
                c.fail('ENGINE_VIEW_CHANGED', '准备时来源或经验已变化，未沿用过时批准。', 409)
            source = detail['snapshot']
            value = {'schema': 'security-engine-integration-preparation/1', 'contract': CONTRACT,
                     'workspace': self.manager.store.workspace, 'snapshot_id': snapshot_id,
                     'task_id': view['task_id'], 'created_at': timestamp(), 'view_sha256': view['view_sha256'],
                     'prepared': True, 'input_manifest': {k: deepcopy(source[k]) for k in
                         ('id', 'project_id', 'upload_id', 'source_sha256', 'selection_sha256', 'files')},
                     'method': view['method'], 'basis': view['basis'], 'experience': view['experience'],
                     'request_template': template, 'execution_url': BASE + '/tasks' if template else None,
                     'readiness': {'ready': readiness.get('ready', False), 'gaps': readiness.get('gaps', [])},
                     'dispatch_allowed': False, 'target_execution': False, 'model_calls': 0,
                     'notice': '已准备并保存；尚未运行。模板local_confirmed=false，须另经现有显式执行入口核对资源和准入。'}
            # 内容寻址排除自身id字段，避免自引用；下载时同样计算，文件被改不能仍以旧id读出。
            identity = 'eh-' + c.digest(c.encoded(value)); value['id'] = identity
            folder = self._folder(identity)
            if folder.exists():
                c.fail('ENGINE_HANDOFF_RETAINED', '此交接原件已存在，未覆盖或自动重建。', 409)
            raw = c.encoded(value)
            if len(raw) > 4 * 1024 * 1024:
                c.fail('ENGINE_HANDOFF_SIZE', '交接原件超过4MiB，未保存可误读的截断材料。', 409)
            folder.mkdir(parents=True, exist_ok=False)
            save_new(folder / 'handoff.json', raw)
            return value | {'sha256': c.digest(raw), 'download_url': f'{BASE}/projects/{snapshot_id}/engine-integration/handoffs/{identity}'}
        return self.manager.store.command(key, 'security.engine.prepare:' + snapshot_id, payload, operation)

    def download(self, snapshot_id, identity):
        """按认证工作区和准确交接读取原字节，不扫描别的工作区或从E目录寻找替代原件。"""
        self.projects.detail(snapshot_id, verify_sources=False)
        path = ordinary(self._folder(identity) / 'handoff.json')
        if not path.is_file():
            c.fail('ENGINE_HANDOFF_NOT_FOUND', '当前工作区没有此交接。', 404)
        if path.stat().st_size > 4 * 1024 * 1024:
            c.fail('ENGINE_HANDOFF_SIZE', '交接原件超出读取预算。', 409)
        raw = path.read_bytes()
        if len(raw) > 4 * 1024 * 1024:
            c.fail('ENGINE_HANDOFF_SIZE', '交接读取时大小变化。', 409)
        value = strict_json(raw)
        if type(value) is not dict:
            c.fail('ENGINE_HANDOFF_BINDING', '交接原件不是准确对象。', 409)
        if raw != c.encoded(value):
            c.fail('ENGINE_HANDOFF_CHANGED', '交接原字节不是保存时的准确规范编码。', 409)
        if (value.get('workspace') != self.manager.store.workspace or value.get('snapshot_id') != snapshot_id
                or value.get('id') != identity or value.get('schema') != 'security-engine-integration-preparation/1'):
            c.fail('ENGINE_HANDOFF_BINDING', '交接与当前工作区或快照不符。', 409)
        if 'eh-' + c.digest(c.encoded({k: v for k, v in value.items() if k != 'id'})) != identity:
            c.fail('ENGINE_HANDOFF_CHANGED', '交接原字节的规范内容摘要已变化。', 409)
        return raw

    def candidate(self, snapshot_id, task_id, identity):
        """依据准确任务原件展开静态证据；不把witness解释为已发生的运行轨迹。"""
        analysis, request, state = self.views.load(snapshot_id, task_id)
        result = Findings(self.manager, self.projects).read_json(state, 'result.json', 64 * 1024 * 1024)
        row = next((r for r in result.get('observations', []) if r['id'] == identity), None)
        if row is None:
            c.fail('ENGINE_CANDIDATE_SCOPE', '此任务没有该候选，未跨运行寻找同名项。', 404)
        from security_engine.project.context import snippet
        sources = []
        for role, loc in (('input', row.get('input_location')), ('sink', row.get('sink_location'))):
            if not loc or not loc.get('span'):
                continue
            entry = next((e for e in request['specification']['inputs'] if e['path'] == loc['path']), None)
            if entry is None:
                c.fail('ENGINE_EVIDENCE_SOURCE', '证据源码不在本次输入内。', 409)
            raw = ordinary(task_records.folder(self.manager.root, task_id) / 'job/source' / c.relative_path(entry['path'])).read_bytes()
            if len(raw) != entry['bytes'] or c.digest(raw) != entry['sha256']:
                c.fail('ENGINE_EVIDENCE_SOURCE', '证据源码原件摘要不符。', 409)
            excerpt = snippet(entry['path'], loc['span'], raw)
            if excerpt is not None:
                sources.append({'role': role, 'source': excerpt})
        return {'schema': 'security-engine-candidate-evidence/1', 'snapshot_id': snapshot_id, 'task_id': task_id,
                'candidate_id': identity, 'basis': {k: request['specification'][k] for k in
                    ('rule_pack', 'adapter_version', 'composition_sha256', 'rule_pack_sha256', 'model_pack_sha256')}
                    | {k: analysis[k] for k in ('workspace', 'snapshot_id', 'project_id', 'input_sha256')},
                'candidate': deepcopy(row), 'sources': sources, 'result_sha256': state['artifacts']['result.json']['sha256'],
                'dispatch_allowed': False, 'model_calls': 0, 'notice': '静态证据及脱敏源码，不证明实际可达、执行或漏洞成立。'}
