# 原生规则结果的绑定与归一；静态路径保持候选属性，不由适配器升级成运行轨迹。
"""Versioned projection of real native rule-stage output; no inferred successes."""
from pathlib import PurePosixPath
from engine_protocol.rules import digest, validate_span, require, RuleResult
from . import contracts as c
from .native_tool import IMAGE, PACK, ADAPTER, PROFILE, installation, pack_version, project_format
from .adapters.osv import strict_json

DESCRIPTOR = c.EngineDescriptor('native-sast', 'sast', '原生源码风险候选', '0.2.0-rc1', ADAPTER, PACK, 'se.rule_result/1')
EXTENSIONS = {'.py': 'python', '.js': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript', '.jsx': 'javascript'}
GAPS = ['仅支持本包已建模API与Python/JavaScript语法，动态导入、反射、复杂对象/副作用保留缺口。',
        '处理跨函数摘要不等于所有框架调用闭合；静态路径不是实际运行轨迹或已确认安全问题。',
        'HTTP输入以字符串分支建模，实际输入类型、路由到达性、接收者及运行条件须复核。',
        '选中规则无候选不等于安全；解析失败/未知/未运行逐文件保留，旧计划和结果不改写。']
POSSIBLE_PACK = 'e-development-mechanisms/0.2.3-rc1'
# 只扩展精确包版本，不扩展假设模型身份；旧包/旧请求的验证语义原样保留。
POSSIBLE_PACKS = frozenset((POSSIBLE_PACK, 'e-development-mechanisms/0.2.4-rc1'))
POSSIBLE_SINK_MODEL = 'e-i3.possible-sequelize-query'
POSSIBLE_TARGET = 'hypothesis.sequelize.instance.query'
POSSIBLE_PREFIX = '可能接收者身份未证明；'


def validate_possible_candidate(row, spec):
    """只识别具名新模型；未知.query本身不是允许发布可能风险的许可。"""
    sink = row.get('sink_model')
    if not isinstance(sink, dict) or sink.get('id') != POSSIBLE_SINK_MODEL:
        return False
    require(spec.get('rule_pack') in POSSIBLE_PACKS and row.get('rule_id') == 'native.sql',
            'NATIVE_POSSIBLE_PACK_OR_RULE')
    require(set(sink) == {'id', 'target'} and sink['target'] == POSSIBLE_TARGET,
            'NATIVE_POSSIBLE_TARGET')
    evidence = row['evidence']
    gaps = evidence['gaps']
    require(row.get('classification') == 'candidate_only' and row.get('review_required') is True
            and evidence.get('state') == 'partial_static', 'NATIVE_POSSIBLE_CLASSIFICATION')
    # 接收者身份和失效原因必须留在原件，不能只在界面用一句提示遮住缺失事实。
    require('possible_receiver_identity' in gaps and len(set(gaps)) >= 2
            and all(type(value) is str and value.strip() for value in gaps)
            and row.get('conditions'), 'NATIVE_POSSIBLE_GAPS')
    require(row.get('source_token') is not None and type(row.get('source_model')) is dict
            and type(row.get('input_location')) is dict and evidence.get('paths'),
            'NATIVE_POSSIBLE_SOURCE_PATH')
    require(all(path and path[0].get('operation') == 'rule_source'
                and path[0].get('location') == row['input_location'] for path in evidence['paths']),
            'NATIVE_POSSIBLE_SOURCE_PATH')
    return True


def validate_candidate_calls(raw, spec, analysis):
    """新包候选与同批公开调用事实互认；假设不能冒充已绑定模型，旧包不回写。"""
    if spec.get('rule_pack') not in POSSIBLE_PACKS:
        return
    # 公开项目地图允许按原预算截断；普通候选仍沿原始路径与模型目录核验，
    # 不把地图完备性偷偷变成它们的新发布判据。只有新假设明确依赖unknown事实。
    possible_rows = [row for row in raw['observations'] if validate_possible_candidate(row, spec)]
    if not possible_rows:
        return
    require(type(analysis) is dict and type(analysis.get('calls')) is list,
            'NATIVE_CANDIDATE_CALLS_REQUIRED')
    for row in possible_rows:
        span = row['sink_location']['span']
        matches = [call for call in analysis['calls']
                   if call.get('path') == span['path'] and call.get('span') == span]
        require(len(matches) == 1, 'NATIVE_CANDIDATE_CALL_IDENTITY')
        call = matches[0]
        require(call.get('resolution') == 'unknown' and call.get('model_id') is None,
                'NATIVE_POSSIBLE_NOT_BOUND')


# 仅为具名旧rc1保留隐式包标识兼容，其余版本必须显式声明支持的包。
def version_identity(spec):
    # The original direct-validator API identified rc1 by adapter_version alone.
    # Keep that exact legacy API; new adapters must carry an explicit pack.
    pack = spec.get('rule_pack')
    if pack is None and spec.get('adapter_version') == 'native-source-adapter/0.1.0-rc1':
        pack = 'native-source/0.1.0-rc1'
    adapter, stage = pack_version(pack)
    require(spec.get('adapter_version') == adapter, 'NATIVE_OUTPUT_VERSION')
    return adapter, stage, pack


# 核已安装组合并固定本次规则集合（未提供选择时取包内全部规则）；输入、规则、模型和项目清单摘要固定到选择计划，不执行项目。
def selection(root, detail, selected=None, *, engine_revision=None):
    if engine_revision is None:
        install, directory, rules, models = installation(root)
    else:
        # 候选必须显式选择；默认已验安装和历史请求不改指针。
        from .native_candidate import load
        install, directory, rules, models = load(root, engine_revision)
    pack = rules['id'] + '/' + rules['version']
    adapter, _ = pack_version(pack)
    chosen = selected if selected is not None else [r['id'] for r in rules['rules']]
    gaps = GAPS if pack not in ('native-source/0.1.3-rc1','native-source/0.1.3-rc2','native-source/0.1.3-rc3','native-source/0.2.0-rc1') else [
        *GAPS[:2],
        'HTTP来源以字符串路径为基础；NoSQL结构/操作符仅作需复核的对象类型条件分支；驱动转换/版本、路由和接收者须核。',
        '模板正文、普通上下文与autoescape配置分别判定；模板文件正文和数据库到渲染的存储链未全量建模。',
        GAPS[-1]]
    if type(chosen) is not list or not chosen or not all(type(x)is str for x in chosen) or len(chosen) != len(set(chosen)) or not set(chosen) <= {r['id'] for r in rules['rules']}: c.fail('NATIVE_RULE_SELECTION', '需显式选择当前包的规则。')
    inputs = [{k: row[k] for k in ('path', 'bytes', 'sha256')} | {'language': EXTENSIONS[PurePosixPath(row['path']).suffix.lower()]}
              for row in detail['snapshot']['files'] if PurePosixPath(row['path']).suffix.lower() in EXTENSIONS]
    if not inputs: c.fail('NATIVE_SOURCE_EMPTY', '当前快照没有本包支持的Python/JS实现文件；不推作已检查。', 409)
    spec = {'schema': 'security-native-specification/v1', 'engine': 'native-sast', 'adapter_version': adapter,
        'rule_pack': pack, 'rule_pack_sha256': install['rule_pack_sha256'], 'model_pack_sha256': install['model_pack_sha256'],
        'composition_sha256': install['composition_sha256'], 'composition_path': install['composition_path'],
        'image_id': IMAGE, 'docker_sha256': install['docker_sha256'], 'container_profile': PROFILE,
        'tool': {'version': DESCRIPTOR.version, 'sha256': install['composition_sha256']},
        'inputs': inputs, 'selected_rules': sorted(chosen), 'excluded_count': len(detail['snapshot']['excluded']),
        'unsupported_file_count': len(detail['snapshot']['files']) - len(inputs), 'gaps': gaps,
        'source_execution': False, 'security_confirmation': False}
    spec['project_id']=detail['snapshot']['project_id']
    if engine_revision is not None:
        spec.update(engine_revision=engine_revision, worker_path=install['worker_path'])
        if pack in ('e-development-mechanisms/0.2.0-rc1', 'e-development-mechanisms/0.2.1-rc1',
                    'e-development-mechanisms/0.2.2-rc1', *POSSIBLE_PACKS):
            spec['gaps'] = [*GAPS,
                'I3开发包仅含查询结构、目的地址、命令解释及路径使用四机制；不继承旧11规则或旧包成绩。',
                'Django/Express来源需准确路由角色；req/request拼写不能代替入口证明，路径规范化也不等于净化。']
        else:
            spec['gaps'] = [*GAPS, 'I2开发包只含查询结构、目的地址和命令解释三个机制；不继承旧11规则的覆盖或准入。']
            if engine_revision == 'e0008-i3-compat':
                spec['gaps'].append('本候选仅用I3代码核旧I2包兼容，规则/模型与原15预期不变，不代表I3严格来源或路径效果通过。')
    if project_format(pack):
        spec['project_inventory']=[{k:e[k]for k in ('path','bytes','sha256')}for e in detail['snapshot']['files']]
        spec['project_source_sha256']=detail['snapshot']['source_sha256']
    plan = {'schema': 'security-native-selection/v1', 'snapshot_id': detail['snapshot']['id'],
        'snapshot_source_sha256': detail['snapshot']['source_sha256'], 'original_plan_sha256': detail['plan']['sha256'],
        'specification': spec, 'rules': [r for r in rules['rules'] if r['id'] in chosen],
        'why': '依据文件语言、固定导入/构造/API模型及真实抽象数据关系提出候选，不加载项目规则或执行源码。',
        'expected': '为实际命中的规则保存输入/调用/摘要缺口/接收接口的字节与行列证据；无证据不补确认。',
        'conditions': ['Windows可用内存至少4GiB、Linux宿主至少2GiB、固定既有镜像、每文件解析/降低5秒。',
                       '本次显式确认规则和材料范围；容器无网络、源码只读，不安装依赖。']}
    return spec, plan, c.digest(c.encoded(plan))


# 核完整输出契约、运行身份、规则／模型／组合及逐文件覆盖，complete必须由全部文件状态支持。
# 每个源码点须以实际字节验证span和行列；指纹唯一，路径步数有界，runtime_trace与security_confirmation必须为False。
def validate_raw(raw, spec, reader, *, task_id, workspace, snapshot_id):
    RuleResult.parse(raw)
    require(type(raw) is dict and raw.get('schema') == 'se.rule_result/1' and raw.get('engine') == 'native-sast', 'NATIVE_OUTPUT_SCHEMA')
    adapter, stage, _ = version_identity(spec)
    require(spec['adapter_version'] == adapter and raw.get('engine_version') == DESCRIPTOR.version and raw.get('rule_stage_version') == stage, 'NATIVE_OUTPUT_VERSION')
    require(raw.get('source_execution') is False and raw.get('security_confirmation') is False and raw.get('control_stop') is None, 'NATIVE_OUTPUT_PURPOSE_OR_CONTROL')
    require((raw.get('task_id'), raw.get('workspace'), raw.get('snapshot_id')) == (task_id, workspace, snapshot_id), 'NATIVE_OUTPUT_BINDING')
    for key in ('rule_pack_sha256', 'model_pack_sha256', 'composition_sha256', 'selected_rules'):
        require(raw.get(key) == spec[key], 'NATIVE_OUTPUT_IDENTITY')
    entries = {r['path']: r for r in spec['inputs']}
    coverage = raw.get('coverage')
    require(type(coverage) is list and len(coverage) == len(entries) and len({r['path'] for r in coverage}) == len(entries), 'NATIVE_COVERAGE_COUNT')
    for row in coverage:
        require(row.get('path') in entries and all(row.get(k) == entries[row['path']][k] for k in ('path','bytes','sha256','language')) and row.get('state') in ('complete','partial','failed','not_run') and type(row.get('reasons')) is list, 'NATIVE_COVERAGE_SOURCE')
    require(raw.get('analysis_state') in ('complete','partial') and (raw['analysis_state'] != 'complete' or all(r['state'] == 'complete' for r in coverage)), 'NATIVE_COVERAGE_COMPLETION')
    rows = raw.get('observations')
    require(type(rows) is list and len(rows) <= 10000 and type(raw.get('observation_count')) is int and len(rows) == raw['observation_count'], 'NATIVE_ROW_COUNT')
    cache = {}
    # 按本次输入缓存原字节，再核工作区／项目／快照和字节坐标，不只接受看似合法的行号。
    def point(value):
        require(type(value) is dict and value.get('path') in entries, 'NATIVE_POINT_SOURCE')
        entry = entries[value['path']]
        require(all(value.get(k) == entry[k] for k in ('path','bytes','sha256')), 'NATIVE_POINT_IDENTITY')
        if entry['path'] not in cache: cache[entry['path']] = reader(entry)
        span = validate_span(value['span'], entry, cache[entry['path']])
        require(value['start'] == {'line':span['start_line'],'col':span['start_column_byte']+1,'offset':span['start_byte']}
                and value['end'] == {'line':span['end_line'],'col':span['end_column_byte']+1,'offset':span['end_byte']}, 'NATIVE_POINT_COORDINATES')
        require(span.get('workspace_id') == workspace and span.get('snapshot_id') == snapshot_id, 'NATIVE_POINT_SCOPE')
        require(span.get('project_id')==spec['project_id'],'NATIVE_POINT_PROJECT')
    seen = set()
    for row in rows:
        require(row.get('schema') == 'se.rule_candidate/1' and row.get('rule_id') in spec['selected_rules'], 'NATIVE_CANDIDATE_RULE')
        require(row.get('classification') == 'candidate_only' and row.get('review_required') is True and row.get('workspace') == workspace and row.get('snapshot_id') == snapshot_id, 'NATIVE_CANDIDATE_SCOPE')
        for key in ('rule_pack_sha256','model_pack_sha256'): require(row.get(key) == spec[key], 'NATIVE_CANDIDATE_PACK')
        sink = row['sink_location']; point(sink)
        require(row['source'] == {k:sink[k] for k in ('path','bytes','sha256')} and row['start'] == sink['start'] and row['end'] == sink['end'], 'NATIVE_CANDIDATE_LOCATION')
        if row['input_location'] is not None: point(row['input_location'])
        identity={'rule':row['rule_id'],'path':sink['path'],'source_sha256':sink['sha256'],
            'start':sink['start'],'end':sink['end'],'source_token':row.get('source_token'),
            'rule_pack_sha256':spec['rule_pack_sha256'],'model_pack_sha256':spec['model_pack_sha256']}
        require(digest(identity)==row.get('fingerprint') and row.get('id')=='candidate.'+row['fingerprint'],'NATIVE_FINGERPRINT')
        evidence = row['evidence']
        require(evidence.get('format') == 'native-static-path/v1' and evidence.get('runtime_trace') is False and evidence.get('security_confirmation') is False and evidence.get('state') in ('partial_static','model_supported_static'), 'NATIVE_EVIDENCE_KIND')
        require(type(evidence['paths']) is list and len(evidence['paths']) <= 8 and type(evidence['gaps']) is list, 'NATIVE_EVIDENCE_COUNT')
        for path in evidence['paths']:
            require(type(path) is list and 1 <= len(path) <= 256 and len({p['id'] for p in path}) == len(path), 'NATIVE_EVIDENCE_PATH')
            for step in path: point(step['location'])
            require(path[0]['operation'] == 'rule_source', 'NATIVE_EVIDENCE_START')
        require(row['severity'] in ('high','medium','low') and type(row['conditions']) is list, 'NATIVE_CANDIDATE_RATING')
        validate_possible_candidate(row, spec)
        c.sha(row['fingerprint']); require(row['fingerprint'] not in seen, 'NATIVE_DUPLICATE_CANDIDATE'); seen.add(row['fingerprint'])
    return raw


class NativeAdapter:
    descriptor = DESCRIPTOR
    def inspect(self, context): return self.prepare({}, context)
    def prepare(self, request, context): return selection(context['root'], context, request.get('selected_rules'))[0]
    # 新版项目分析bundle另核项目清单和来源摘要；旧版只解析原规则结果，原件指针保留相应前缀。
    def parse(self, artifacts):
        wire = strict_json(artifacts['stdout']); request = artifacts['request']; spec = request['specification']
        analysis=None;prefix=''
        if project_format(spec.get('rule_pack')):
            from engine_protocol.project import unbundle,validate_bound
            raw,analysis=unbundle(wire);prefix='/rule_result'
            job={'task_id':request['id'],'workspace':request['workspace'],'project_id':spec['project_id'],'snapshot_id':request['snapshot']['id'],
                'files':spec['inputs'],**{k:spec[k]for k in ('composition_sha256','rule_pack_sha256','model_pack_sha256')}}
            validate_bound(analysis,job,artifacts['reader'],spec['project_inventory'])
            require(analysis['input_sha256']==spec['project_source_sha256'],'PROJECT_SNAPSHOT_SOURCE')
        else:raw=wire
        validate_raw(raw, spec, artifacts['reader'], task_id=request['id'], workspace=request['workspace'], snapshot_id=request['snapshot']['id'])
        validate_candidate_calls(raw, spec, analysis)
        adapter, _, pack = version_identity(spec)
        rows = [{**r, 'engine': 'native-sast', 'raw_ref': {'artifact':'stdout.json','pointer':prefix+'/observations/' + str(i)}} for i,r in enumerate(raw['observations'])]
        result={'schema':'security-native-result/v1','engine':'native-sast','engine_version':DESCRIPTOR.version,
            'adapter_version':spec['adapter_version'],'task_id':request['id'],'snapshot_id':request['snapshot']['id'],
            'plan_sha256':request['plan_sha256'],'analysis_state':raw['analysis_state'],
            'image_id':IMAGE,'tool_sha256':spec['composition_sha256'],'rule_pack':pack,
            'rule_pack_sha256':spec['rule_pack_sha256'],'model_pack_sha256':spec['model_pack_sha256'],
            'composition_sha256':spec['composition_sha256'],'raw_stdout_sha256':c.digest(artifacts['stdout']),
            'observations':rows,'observation_count':len(rows),'selected_file_count':len(spec['inputs']),
            'scanned_file_count':sum(r['state'] in ('complete','partial') for r in raw['coverage']),
            'unsupported_file_count':spec['unsupported_file_count'],'excluded_count':spec['excluded_count'],
            'coverage':'逐文件状态见file_coverage；文件纳入不等于每个安全问题都已覆盖。',
            'file_coverage':raw['coverage'],'gaps':spec['gaps'] + raw['gaps'],
            'tool_errors':raw['tool_errors'] + raw['diagnostics'],
            'unscanned_files':[r['path'] for r in raw['coverage'] if r['state'] in ('failed','not_run')],
            'conclusion':'静态规则候选，需结合接口条件与源码复核；未确认可利用性或整体安全。'}
        if analysis is not None:result['project_analysis']=analysis
        return result
