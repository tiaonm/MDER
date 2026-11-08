"""首次分析前冻结新资料、逐例预期和方法；不登记平台来源、不启动扫描器。"""
from pathlib import Path
import base64
import json
import sys

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))
from product_console.security import contracts as c
from product_console.security import intake_policy
from product_console.security.native_candidate import load
from product_console.security.engine_evaluation import validate_dataset_manifest, dataset_public_view
from verification.d134.acquire import HOME, PROJECTS, put, ref

WORKSPACE = '5f32a1881c97b9a2c8bde43261c948ac6419941cceb60df9f9c29a6ebf85dff0'
BUDGET = {'docker_commands_maximum': 80, 'cleanup_reserve': 40,
          'wall_seconds_maximum': 3600, 'host_minimum_bytes': 4294967296,
          'C_reserve_bytes': 2147483648, 'D_reserve_bytes': 2147483648,
          'file_deadline_ms': 5000}

# 上游声明与源码人工静态核对形成初始预期，不读取本引擎输出、不修改引擎来适配这些位置。
CASES = {
    'breakableflask': (
        ('bf-command-wrapper', 'main.py', 'native.command', 172, 172, 'positive', 'upstream_expected',
         '上游README列出命令解释风险；表单值经过lookup→rp包装器到解释调用，需保留跨函数条件。'),
        ('bf-sql-query', 'main.py', 'native.sql', 484, 484, 'positive', 'upstream_expected',
         '上游README列出SQL风险；请求类别值经where与query_build组合进入SQL文本。'),
        ('bf-fixed-database-list', 'main.py', 'native.sql', 626, 626, 'normal', 'operator_review_required',
         '此单元限定初始化分支的固定数据库枚举语句，不宣称整个初始化逻辑或项目安全；需独立复核。'),
        ('bf-fixed-table-list', 'main.py', 'native.sql', 648, 648, 'normal', 'operator_review_required',
         '此单元限定固定表清单语句，不把相邻动态标识符构造一并当正常；需独立复核。'),
    ),
    'dvna': (
        ('dvna-raw-sql', 'core/appHandler.js', 'native.sql', 11, 13, 'positive', 'operator_review_required',
         '上游原源码的请求值参与原始SQL文本，调用Sequelize.query；原始API及模型关系需复核。'),
        ('dvna-command', 'core/appHandler.js', 'native.command', 39, 44, 'positive', 'operator_review_required',
         '请求字段参与命令字符串进入child_process.exec；只做源码候选预期，不执行该调用。'),
        ('dvna-static-orm-query', 'core/appHandler.js', 'native.sql', 48, 55, 'normal', 'operator_review_required',
         '静态ORM查询没有外部值拼成原始SQL；本例仅此SQL文本机制，不评定其他问题。'),
        ('dvna-structured-orm-query', 'core/appHandler.js', 'native.sql', 59, 65, 'normal', 'operator_review_required',
         '请求值位于ORM结构化查询值中而非原始SQL文本；需核Sequelize具体版本语义，未据此颁发准确率。'),
    ),
}


def main():
    install, _, rules, _ = load(ROOT, 'e0012-i3')
    if WORKSPACE not in install['engineering_workspaces']:
        raise ValueError('D134_ENGINEERING_WORKSPACE_NOT_ADMITTED')
    baseline = json.loads((HOME / 'method-before-new-sources.json').read_bytes())
    if any(install[k] != v for k, v in baseline['methods']['e0012-i3'].items()):
        raise ValueError('D134_BASELINE_CHANGED_BEFORE_FIRST_RUN')
    put(HOME / 'candidate-install.json', install)
    projects, checked_datasets = [], []
    for name, repo, revision in PROJECTS:
        directory = HOME / 'holdout-private' / name
        identity = json.loads((directory / 'identity.json').read_bytes())
        if identity['repository'] != repo or identity['revision'] != revision:
            raise ValueError('D134_UPSTREAM_IDENTITY_CHANGED')
        sources, files = [], []
        for path in sorted((directory / 'source').rglob('*')):
            if not path.is_file():
                continue
            relative = path.relative_to(directory / 'source').as_posix()
            raw = path.read_bytes()
            language = 'python' if relative.endswith('.py') else 'javascript'
            entry = {'path': relative, 'bytes': len(raw), 'sha256': c.digest(raw), 'language': language}
            sources.append({**entry, 'source_ref': ref(path)})
            if not raw:
                continue
            files.append({**entry, 'content_base64': base64.b64encode(raw).decode('ascii'),
                          'origin': {'url': 'https://github.com/' + repo + '/blob/' + revision + '/' + relative,
                                     'revision': revision,
                                     'license': 'MIT (LICENSE原件已保存)' if name == 'dvna'
                                     else 'NOASSERTION：本次固定上游未附LICENSE；不授权再分发或用于生成发布包。'}})
        actual_refs = sorted((row['source_ref'] for row in sources), key=lambda row: row['path'])
        if actual_refs != sorted(identity['sources'], key=lambda row: row['path']):
            raise ValueError('D134_SOURCE_SET_CHANGED')
        cases = [{'id': key, 'path': path, 'mechanism': mechanism, 'start_line': start, 'end_line': end,
                  'expected': expected, 'oracle': {'kind': kind,
                      'reference': 'https://github.com/' + repo + '/blob/' + revision + '/' +
                                   ('README.md' if kind == 'upstream_expected' else path),
                      'explanation': explanation}}
                 for key, path, mechanism, start, end, expected, kind, explanation in CASES[name]]
        dataset = {'schema': 'security-engine-evaluation-dataset/1', 'workspace': WORKSPACE,
                   'id': 'd134-' + name + '-first-source-review', 'name': name + '首次固定源码评估（审核待完成）',
                   'files': files, 'cases': cases, 'separation': {'purpose': 'holdout',
                       'used_for_development': False,
                       'declaration': '首次分析前冻结；本轮未修改检测算法/规则/模型。仅M读取源码/预期，未给E。'
                                      '尚无受信独立审核，不把首次未见资料或上游标签当成准确率通过；'
                                      '如交E定位修订，暴露范围转回归，修后不得继续称未见资料。'}}
        validated = validate_dataset_manifest(dataset, workspace=WORKSPACE)
        put(directory / 'dataset.json', dataset)
        public = dataset_public_view(validated)
        put(directory / 'dataset-public.json', public)
        inventory = json.loads((directory / 'inventory.json').read_bytes())
        excluded = [{'path': row['path'], 'reason': row['reason']}
                    for row in inventory if row['kind'] == 'file' and row['reason'] != 'selected_source']
        upload = {'schema': 'security-upload-request/v2', 'name': name + '固定源码（未导入）',
                  'version_label': revision, 'policy_version': intake_policy.VERSION,
                  'files': [{k: row[k] for k in ('path', 'bytes', 'sha256')} for row in sources],
                  'excluded': excluded}
        c.manifest(upload)
        put(directory / 'upload-request-not-admitted.json', upload)
        projects.append({'name': name, 'repository': repo, 'revision': revision, 'files': sources,
                         'dataset_ref': ref(directory / 'dataset.json'),
                         'source_identity_ref': ref(directory / 'identity.json'),
                         'archive_ref': identity['archive'], 'public_ref': ref(directory / 'dataset-public.json')})
        checked_datasets.append({'name': name, 'sha256': validated['sha256'],
                                 'summary': validated['summary'], 'qualification': validated['qualification']})
    scope = {'schema': 'd134-independent-scope/1', 'version': 'independent-source-evaluation/0.1.0-rc1',
             'primary_revision': 'e0012-i3', 'workspace': WORKSPACE,
             'method_ref': ref(HOME / 'candidate-install.json'),
             'baseline_ref': ref(HOME / 'method-before-new-sources.json'),
             'projects': projects, 'budget': BUDGET, 'platform_import': False,
             'source_capacity_change': False, 'source_capacity_user_choice': '暂不扩容',
             'source_identity': 'non_platform_source_identity',
             'expected_case_count': 8, 'old_group_docker_consumed_for_audit': 1441,
             'old_group_scope_or_budget_inherited': False, 'target_starts': 0, 'model_calls': 0,
             'production_admission': False,
             'coverage_limits': ['首次只评价Python/JS的SQL文本与命令解释两个机制；不冒充四规则族全部独立验证。',
                                 '模板、数据层业务语义、路径/SSRF独立资料及其他问题不在本次八单元分母。',
                                 '既有全局/局部未知保持；没有可信审核时准确率为null。',
                                 'BreakableFlask许可待确认，本轮仅内部固定源码评价，不再分发或生成规则发布物。']}
    put(HOME / 'evaluation-scope.json', scope)
    put(HOME / 'preparation-result.json', {'schema': 'd134-material-preparation/1', 'passed': True,
        'scope': ref(HOME / 'evaluation-scope.json'), 'projects': checked_datasets,
        'first_analysis_runs': 0, 'platform_imports': 0, 'source_capacity_changed': False,
        'target_starts': 0, 'model_calls': 0, 'independent_accuracy_accepted': False})
    print(c.encoded({'projects': len(projects), 'source_files': sum(len(p['files']) for p in projects),
                     'cases': 8, 'scope': ref(HOME / 'evaluation-scope.json'), 'first_analysis_runs': 0}).decode())


if __name__ == '__main__':
    main()
