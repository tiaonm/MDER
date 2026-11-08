"""M应用层接入入口；与E公共wire分离，所有GET仅取已保存材料。"""
from . import contracts as c
from .engine_integration import EngineIntegration, selected_task


def routes(handler, parts, query, key, manager, projects):
    """仅新增封闭平台路由，沿用外层会话/同源/CSRF及旧任务执行入口。"""
    from .ai.routes import manager_for as ai_for
    snapshot = parts[1]
    service = EngineIntegration(manager, projects, ai_for(handler.server))
    if handler.command == 'GET':
        if len(parts) == 3:
            handler.send_json(200, service.view(snapshot, selected_task(query)))
        elif len(parts) == 5 and parts[3] == 'handoffs':
            handler.send_bytes(200, service.download(snapshot, parts[4]), 'application/json', filename='engine-handoff.json')
        elif len(parts) == 5 and parts[3] == 'kernel-drafts':
            from .engine_kernel_records import KernelDrafts
            handler.send_bytes(200, KernelDrafts(manager, projects, ai_for(handler.server)).download(snapshot, parts[4]),
                               'application/json', filename='engine-kernel-draft.json')
        elif len(parts) == 5 and parts[3] == 'evaluations':
            from .engine_evaluation_records import EngineEvaluations
            handler.send_bytes(200, EngineEvaluations(manager, projects).download(snapshot, parts[4]),
                               'application/json', filename='engine-run-evaluation.json')
        elif len(parts) == 7 and parts[3] == 'runs' and parts[5] == 'candidates':
            handler.send_json(200, service.candidate(snapshot, parts[4], parts[6]))
        else:
            c.fail('ENGINE_ROUTE', '引擎接入只读路径不存在。', 404)
    elif handler.command == 'POST' and len(parts) == 4 and parts[3] == 'prepare':
        handler.send_json(200, service.prepare(snapshot, handler.read_body(maximum=8192), key))
    elif handler.command == 'POST' and len(parts) == 4 and parts[3] == 'kernel-drafts':
        from .engine_kernel_records import KernelDrafts
        handler.send_json(200, KernelDrafts(manager, projects, ai_for(handler.server)).create(snapshot,
                            handler.read_body(maximum=8192), key))
    elif handler.command == 'POST' and len(parts) == 4 and parts[3] == 'evaluation-preview':
        # 此入口只预检材料/预期身份，不采纳客户端自报的真实扫描成绩或独立准入。
        from .engine_evaluation import validate_dataset_manifest
        body = handler.read_body(maximum=2 * 1024 * 1024)
        c.fields(body, {'dataset'})
        projects.detail(snapshot, verify_sources=False)
        data = validate_dataset_manifest(body['dataset'], workspace=manager.store.workspace)
        handler.send_json(200, {'schema': 'security-engine-evaluation-preview/1', 'snapshot_id': snapshot,
            'manifest_sha256': data['sha256'], 'file_count': len(data['manifest']['files']), 'case_count': len(data['manifest']['cases']),
            'qualification': data['qualification'], 'summary': data['summary'],
            'production_eligible': False, 'independence': 'requires_trusted_review', 'dispatch_allowed': False,
            'notice': '材料结构及原件可核不等于独立预期已批准，也未执行引擎；真实成绩由M从已提交任务核对。'})
    elif handler.command == 'POST' and len(parts) == 4 and parts[3] == 'evaluations':
        # 明确POST只比较既有已完成任务；不接受客户端自报扫描成绩，不派发新任务。
        from .engine_evaluation_records import EngineEvaluations
        handler.send_json(200, EngineEvaluations(manager, projects).create(snapshot,
                          handler.read_body(maximum=2 * 1024 * 1024), key))
    else:
        c.fail('ENGINE_METHOD', '引擎接入不支持此动作；实际执行仍使用原任务入口。', 405)
    return True
