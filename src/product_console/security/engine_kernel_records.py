"""M侧经验纯核草稿记录；E负责纯计算，M负责当前来源、持久化和读写边界。"""
from pathlib import Path
import re
from . import contracts as c
from .adapters.osv import strict_json
from .engine_integration import EngineIntegration
from ..local_projects import ordinary, save_new
from ..store import timestamp

ID = re.compile(r'ekd-[0-9a-f]{64}')


class KernelDrafts:
    """只生成不可执行的审查草稿；没有规则激活、目标运行或供应商调用入口。"""
    def __init__(self, manager, projects, broker):
        self.manager, self.projects, self.broker = manager, projects, broker
        self.views = EngineIntegration(manager, projects, broker)

    def folder(self, identity):
        if type(identity) is not str or not ID.fullmatch(identity):
            c.fail('ENGINE_KERNEL_ID', '纯核草稿标识无效。')
        return ordinary(Path(self.manager.root) / 'runtime/security/engine-kernel-drafts/v1' /
                        c.digest(self.manager.store.workspace.encode('utf8')) / identity)

    def create(self, snapshot_id, payload, key):
        c.fields(payload, {'schema', 'task_id', 'experience_version', 'expected_view_sha256', 'intent'})
        c.schema(payload['schema'], 'security-engine-kernel-draft-request/1')
        c.text(payload['experience_version'], 160, '准确经验版本')
        c.fields(payload['intent'], {'mechanism', 'language', 'exception_codes', 'targets'})
        view = self.views.view(snapshot_id, payload['task_id'])
        if not view['available'] or payload['expected_view_sha256'] != view['view_sha256']:
            c.fail('ENGINE_KERNEL_VIEW_CHANGED', '当前分析或经验已变化，请刷新核对，不回落旧来源。', 409)
        def operation(db):
            from .engine_kernel_bridge import load_candidate_kernel, EngineKernelBridge
            # descriptor只读M明确登记的配置；客户端不能提供模块路径、Permit或机制授权。
            config = ordinary(Path(self.manager.root) / 'config/security-engine-kernel.json')
            if not config.is_file() or config.stat().st_size > 65536:
                c.fail('ENGINE_KERNEL_NOT_READY', '尚无可核纯核候选配置。', 409)
            descriptor = strict_json(config.read_bytes())
            try:
                kernel = load_candidate_kernel(self.manager.root, descriptor)
            except ValueError as exc:
                c.fail('ENGINE_KERNEL_IDENTITY', '纯核候选身份不符：' + str(exc)[:160], 409)
            try:
                if self.views.view(snapshot_id, payload['task_id'])['view_sha256'] != view['view_sha256']:
                    c.fail('ENGINE_KERNEL_VIEW_CHANGED', '准备中经验或来源变化，未继续使用旧批准。', 409)
                result = EngineKernelBridge(self.broker, kernel).propose(snapshot_id, view['task_id'],
                    payload['experience_version'], payload['intent'])
                kernel.assert_current()
            except ValueError as exc:
                c.fail('ENGINE_KERNEL_CONTRACT', '纯核拒绝本次绑定：' + str(exc)[:160], 409)
            finally:
                # 每次请求独立载入并退出私有模块命名空间，不能为省事无限积累旧纯核缓存。
                kernel.close()
            value = {'schema': 'security-engine-kernel-draft/1', 'workspace': self.manager.store.workspace,
                     'snapshot_id': snapshot_id, 'task_id': view['task_id'],
                     'experience_version': payload['experience_version'], 'view_sha256': view['view_sha256'],
                     'created_at': timestamp(), 'result': result, 'executable': False, 'production_admission': False,
                     'target_execution': False, 'model_calls': 0,
                     'notice': '已调用准确E纯核形成草稿分类；不代表新检测器准入、源码效果通过或规则已发布。'}
            identity = 'ekd-' + c.digest(c.encoded(value)); value['id'] = identity
            raw = c.encoded(value)
            if len(raw) > 1024 * 1024:
                c.fail('ENGINE_KERNEL_SIZE', '草稿超过原件保存预算。', 409)
            directory = self.folder(identity); directory.mkdir(parents=True, exist_ok=False)
            save_new(directory / 'draft.json', raw)
            return value | {'sha256': c.digest(raw), 'download_url': '/api/security/v1/projects/' + snapshot_id +
                            '/engine-integration/kernel-drafts/' + identity}
        return self.manager.store.command(key, 'security.engine.kernel-draft:' + snapshot_id, payload, operation)

    def download(self, snapshot_id, identity):
        self.projects.detail(snapshot_id, verify_sources=False)
        p = ordinary(self.folder(identity) / 'draft.json')
        if not p.is_file(): c.fail('ENGINE_KERNEL_NOT_FOUND', '当前工作区没有此草稿。', 404)
        if p.stat().st_size > 1024 * 1024: c.fail('ENGINE_KERNEL_SIZE', '草稿原件超出读取预算。', 409)
        raw = p.read_bytes(); value = strict_json(raw)
        if (type(value) is not dict or raw != c.encoded(value) or value.get('snapshot_id') != snapshot_id
                or value.get('workspace') != self.manager.store.workspace or value.get('id') != identity
                or 'ekd-' + c.digest(c.encoded({k: v for k, v in value.items() if k != 'id'})) != identity):
            c.fail('ENGINE_KERNEL_ORIGINAL_CHANGED', '草稿原字节或来源绑定不符。', 409)
        return raw
