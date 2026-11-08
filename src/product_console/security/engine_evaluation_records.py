"""真实源码任务的效果对照记录：核原件、保存和回读，不派发引擎或审批规则。"""
from pathlib import Path
import re

from . import contracts as c, task_records
from .adapters.osv import strict_json
from .engine_evaluation import validate_dataset_manifest
from .engine_evaluation_run import compare_run
from .findings import Findings
from .project_analysis import ProjectAnalysisViews
from ..local_projects import ordinary, save_new
from ..store import timestamp

VERSION = 'source-run-evaluation-records/0.1.1'
SCHEMA = 'security-engine-run-evaluation-record/1'
IDENTITY = re.compile(r'eer-[0-9a-f]{64}')
MAXIMUM = 2 * 1024 * 1024


class EngineEvaluations:
    """只有已完成且重新解析核对的任务才能比较；客户端不提供观察或完成标志。"""

    def __init__(self, manager, projects):
        self.manager, self.projects = manager, projects
        self.views = ProjectAnalysisViews(manager, projects)

    def folder(self, identity):
        if type(identity) is not str or not IDENTITY.fullmatch(identity):
            c.fail('ENGINE_EVALUATION_ID', '效果对照记录标识无效。')
        workspace = c.digest(self.manager.store.workspace.encode('utf8'))
        return ordinary(Path(self.manager.root) / 'runtime/security/engine-evaluations/v1' / workspace / identity)

    def response(self, snapshot_id, value, raw):
        # 下载地址完全由服务端构成；不采用材料中提供的URL或宿主路径。
        return value | {'sha256': c.digest(raw), 'download_url': '/api/security/v1/projects/' + snapshot_id +
                        '/engine-integration/evaluations/' + value['id']}

    def create(self, snapshot_id, payload, key):
        c.fields(payload, {'schema', 'task_id', 'expected_result_sha256', 'dataset'})
        c.schema(payload['schema'], 'security-engine-run-evaluation-request/1')
        c.identifier(snapshot_id, 'snapshot')
        task_id = payload['task_id']
        if type(task_id) is not str or not task_records.ID.fullmatch(task_id):
            c.fail('ENGINE_EVALUATION_TASK', '需要准确的原生任务标识。')
        c.sha(payload['expected_result_sha256'])
        dataset_raw = c.encoded(payload['dataset'])
        if len(dataset_raw) > MAXIMUM:
            c.fail('ENGINE_EVALUATION_SIZE', '本次冻结资料超过2MiB预算。')
        # 先做有界资料预检；声明holdout或approved不能构造可信审核上下文。
        validate_dataset_manifest(payload['dataset'], workspace=self.manager.store.workspace)
        self.projects.detail(snapshot_id, verify_sources=False)

        def operation(db):
            # load已重解析真实stdout并回读全部任务输入；不调用native.admit、worker或模型。
            _, request, state = self.views.load(snapshot_id, task_id)
            result_ref = state['artifacts'].get('result.json')
            if not result_ref or result_ref['sha256'] != payload['expected_result_sha256']:
                c.fail('ENGINE_EVALUATION_RESULT_CHANGED', '所选运行原件已变化，请刷新后核对。', 409)
            result = Findings(self.manager, self.projects).read_json(state, 'result.json', 64 * 1024 * 1024)
            source_dir = task_records.folder(self.manager.root, task_id) / 'job/source'
            report = compare_run(payload['dataset'], request, state, result,
                workspace=self.manager.store.workspace,
                source_reader=lambda entry: ordinary(source_dir / c.relative_path(entry['path'])).read_bytes())
            value = {'schema': SCHEMA, 'version': VERSION, 'workspace': self.manager.store.workspace,
                     'snapshot_id': snapshot_id, 'task_id': task_id, 'created_at': timestamp(),
                     'actor': self.manager.store.actor, 'dataset_sha256': report['dataset_sha256'],
                     'result_sha256': result_ref['sha256'], 'report': report,
                     'dataset_original': {'bytes': len(dataset_raw), 'sha256': c.digest(dataset_raw)},
                     'source_refs': {name: state['artifacts'][name] for name in ('request.json', 'stdout.json', 'result.json')},
                     'production_admission': False, 'dispatch_allowed': False, 'source_execution': False, 'model_calls': 0,
                     'notice': '已比较本次真实任务与冻结材料；材料预期仍待独立审核，未知不算正常，候选不等于确认漏洞。'}
            identity = 'eer-' + c.digest(c.encoded(value))
            value['id'] = identity
            raw = c.encoded(value)
            if len(raw) > MAXIMUM:
                c.fail('ENGINE_EVALUATION_SIZE', '效果对照记录超过2MiB保存预算。', 409)
            directory = self.folder(identity)
            directory.mkdir(parents=True, exist_ok=False)
            # 先留准确资料原字节再存回执；发生写入/事务失败保留原件，不删除重试。
            save_new(directory / 'dataset.json', dataset_raw)
            save_new(directory / 'evaluation.json', raw)
            return self.response(snapshot_id, value, raw)

        return self.manager.store.command(key, 'security.engine.run-evaluation:' + snapshot_id, payload, operation)

    def download(self, snapshot_id, identity):
        """新服务实例也能读取准确旧记录；不重跑、不把创建时核验冒充当前新检查。"""
        self.projects.detail(snapshot_id, verify_sources=False)
        directory = self.folder(identity)
        path = ordinary(directory / 'evaluation.json')
        if not path.is_file():
            c.fail('ENGINE_EVALUATION_NOT_FOUND', '当前工作区没有此效果对照记录。', 404)
        if path.stat().st_size > MAXIMUM:
            c.fail('ENGINE_EVALUATION_SIZE', '效果对照原件超过读取预算。', 409)
        raw = path.read_bytes()
        value = strict_json(raw)
        if (len(raw) > MAXIMUM or type(value) is not dict or raw != c.encoded(value)
                or value.get('schema') != SCHEMA or value.get('snapshot_id') != snapshot_id
                or value.get('workspace') != self.manager.store.workspace or value.get('id') != identity
                or 'eer-' + c.digest(c.encoded({k: v for k, v in value.items() if k != 'id'})) != identity):
            c.fail('ENGINE_EVALUATION_ORIGINAL_CHANGED', '效果对照原件或来源绑定不符。', 409)
        dataset_path = ordinary(directory / 'dataset.json')
        ref = value['dataset_original']
        if not dataset_path.is_file() or dataset_path.stat().st_size != ref['bytes'] or ref['bytes'] > MAXIMUM:
            c.fail('ENGINE_EVALUATION_DATASET_CHANGED', '冻结评价材料缺失或大小不符。', 409)
        dataset_raw = dataset_path.read_bytes()
        if len(dataset_raw) != ref['bytes'] or c.digest(dataset_raw) != ref['sha256']:
            c.fail('ENGINE_EVALUATION_DATASET_CHANGED', '冻结评价材料原字节已变化。', 409)
        checked = validate_dataset_manifest(strict_json(dataset_raw), workspace=self.manager.store.workspace)
        if checked['sha256'] != value['dataset_sha256'] or checked['sha256'] != value['report']['dataset_sha256']:
            c.fail('ENGINE_EVALUATION_DATASET_CHANGED', '记录与冻结评价材料摘要不符。', 409)
        # 仅返回报告，保留集源码不随报告下载扩散；准确资料仍留服务端受保护目录。
        return raw
