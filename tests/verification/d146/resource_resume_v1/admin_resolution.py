"""精确补分类五个Docker管理命令；不伪造原生helper、历史PID或资源退出回执。"""
from datetime import datetime
import hashlib
import json
import math
from pathlib import Path, PurePosixPath
import stat

VERSION = 'd146-resource-resume/0.1.0-rc1'
RESOLUTION_PATH = 'runtime/d146/r3/resource-continuation/admin-resolution.json'
STARTUP = 'runtime/d146/r3/docker-start-20261108-013346'
INVENTORY_REF = {'path': 'runtime/d146/r3/resource-continuation/source-inventory.json', 'bytes': 3788,
                 'sha256': 'e743369a169ecefe79cd860e5dc56eeeffc6ca7dd712c45ce1a1be91efe321f2'}
TRANSCRIPT_REF = {'path': 'runtime/d146/r3/resource-continuation/historical-command-output-transcript.json', 'bytes': 594,
                  'sha256': '91483b7dc4c5008b02e0bb49e6c94929e24423d071834368100164f229055326'}
EXE = 'D:/Docker/Desktop/resources/bin/docker.exe'
EXE_SHA = 'b8f907c73a89c9bd0a88bddb0cb5008728af4dea0d773b3f3614e9f203737e04'
ARGV = (
    [EXE, '--context', 'desktop-linux', 'info', '--format', '{{json .ID}}|{{json .OSType}}|{{json .ServerVersion}}|{{json .MemTotal}}'],
    [EXE, '--context', 'desktop-linux', 'ps', '--format', '{{json .ID}}'],
    [EXE, 'desktop', 'stop', '--help'],
    [EXE, 'desktop', 'stop', '--timeout', '60'],
    [EXE, '--context', 'desktop-linux', 'info', '--format', '{{json .ID}}|{{json .OSType}}|{{json .ServerVersion}}|{{json .ContainersRunning}}'],
)
INTENT_PATHS = tuple(STARTUP + '/management/%02d.intent.json' % n for n in range(1, 6))
STREAMS = ('health', 'command-02', 'command-03', 'graceful-stop', 'final-health')


def require(value, reason):
    if not value:
        raise ValueError('D146_ADMIN_' + reason)


def _pairs(items):
    value = {}
    for key, item in items:
        require(key not in value, 'DUPLICATE_JSON_KEY')
        value[key] = item
    return value


def _json(raw):
    return json.loads(raw, object_pairs_hook=_pairs,
                      parse_constant=lambda _value: (_ for _ in ()).throw(ValueError('D146_ADMIN_JSON_NUMBER')))


def _path(root, name):
    """引用只读项目根内普通文件；目录连接、穿越与非规范路径全部拒绝。"""
    require(type(name) is str and name and '\\' not in name and ':' not in name, 'REFERENCE_PATH')
    logical = PurePosixPath(name)
    require(not logical.is_absolute() and all(x not in ('', '.', '..') for x in name.split('/')), 'REFERENCE_PATH')
    base = Path(root).resolve()
    target = base
    for part in logical.parts:
        target /= part
        require(not (getattr(target.lstat(), 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT), 'REPARSE')
    require(target.is_file() and target.resolve().is_relative_to(base), 'REFERENCE_FILE')
    return target


def _ref(root, name):
    raw = _path(root, name).read_bytes()
    return {'path': name, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest()}


def _read(root, row):
    require(type(row) is dict and set(row) == {'path', 'bytes', 'sha256'}
            and type(row['bytes']) is int and row['bytes'] >= 0, 'REFERENCE_SHAPE')
    require(_ref(root, row['path']) == row, 'REFERENCE_CHANGED')
    return _path(root, row['path']).read_bytes()


def resolution_reference(root):
    """实际JSON写好后才可计算引用；此函数不制造占位摘要或写文件。"""
    return _ref(root, RESOLUTION_PATH)


def _time(value):
    require(type(value) is str, 'OBSERVATION_TIME')
    result = datetime.fromisoformat(value)
    require(result.tzinfo is not None, 'OBSERVATION_TIME')
    return result


def _sources(root):
    inventory = _json(_read(root, INVENTORY_REF))
    require(set(inventory) == {'schema', 'source_root', 'unchanged_originals', 'refs'}
            and inventory['schema'] == 'd146-admin-source-inventory/1'
            and inventory['source_root'] == STARTUP and inventory['unchanged_originals'] is True, 'INVENTORY')
    rows = inventory['refs']
    require(type(rows) is list and len(rows) == 22, 'INVENTORY_COUNT')
    refs = {row['path']: row for row in rows}
    require(len(refs) == len(rows) and all(name.startswith(STARTUP + '/') for name in refs), 'INVENTORY_PATHS')
    for row in rows:
        _read(root, row)
    base = Path(root).resolve() / STARTUP
    actual = set()
    for path in base.rglob('*'):
        require(not (getattr(path.lstat(), 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT), 'REPARSE')
        if path.is_file():
            actual.add(path.relative_to(Path(root).resolve()).as_posix())
        else:
            require(path.is_dir() and path == base / 'management', 'EXTRA_STARTUP_DIRECTORY')
    require(actual == set(refs), 'STARTUP_FILE_SET')
    require(sorted(name for name in actual if name.endswith('.intent.json')) == list(INTENT_PATHS), 'INTENT_SET')
    intents = [_json(_read(root, refs[name])) for name in INTENT_PATHS]
    schemas = ('docker-start-readonly-health-intent/1', 'docker-start-readonly-intent/1',
               'docker-start-readonly-intent/1', 'docker-start-graceful-stop-intent/1',
               'docker-start-readonly-health-intent/1')
    for row, argv, schema in zip(intents, ARGV, schemas):
        require(row['argv'] == argv and row['schema'] == schema, 'INTENT_IDENTITY')
    times = [_time(row['started_at']) for row in intents]
    require(times == sorted(set(times)), 'INTENT_ORDER')
    return refs, intents


def _completion(root, refs):
    """同步输出、终态及补录观察共同支撑管理分类；accepted或转录任一单项都不够。"""
    doc = lambda name: _json(_read(root, refs[STARTUP + '/' + name]))
    health, stop, result, explorer = (doc(name) for name in ('health.json', 'graceful-stop.json', 'result.json', 'explorer-reopen.json'))
    stdout = lambda stem: _read(root, refs[STARTUP + '/' + stem + '.stdout.log'])
    for stem in STREAMS:
        require(_read(root, refs[STARTUP + '/' + stem + '.stderr.log']) == b'', 'COMMAND_STDERR')
    initial = [_json(item) for item in stdout('health').decode('utf-8').strip().split('|')]
    final = [_json(item) for item in stdout('final-health').decode('utf-8').strip().split('|')]
    require(len(initial) == len(final) == 4 and initial[:3] == final[:3]
            and initial[:3] == [health['engine_ID'], 'linux', health['server_version']]
            and type(initial[3]) is int and initial[3] == health['engine_memory_bytes'] and initial[3] > 0
            and type(final[3]) is int and final[3] == 0, 'HEALTH_OUTPUT')
    require(stdout('command-02') == b'' and b'Usage:  docker desktop stop' in stdout('command-03'), 'READONLY_OUTPUT')
    require(type(stop['exit_code']) is int and stop['exit_code'] == 0 and stop['force_used'] is False
            and stop['old_generation_remaining'] == [] and stop['Linux_pipe_present'] is False
            and stop['stdout'].encode('utf-8') == stdout('graceful-stop') and stop['stderr'] == '', 'STOP_COMPLETION')
    require(result['schema'] == 'd146-r3-docker-start-result/1'
            and type(result['Docker_commands_this_startup']) is int and result['Docker_commands_this_startup'] == 5
            and type(result['Docker_cumulative_after']) is int and result['Docker_cumulative_after'] == 47
            and result['engine_ID'] == initial[0] and result['version'] == initial[2]
            and result['running_containers'] == 0 and result['Linux_engine'] == 'running'
            and result['native_checks'] == result['project_tests'] == result['target_starts'] == result['AI_calls'] == 0
            and result['settings_changed'] is False and result['images_volumes_or_WSL_data_deleted'] is False, 'STARTUP_COMPLETION')
    require(explorer['schema'] == 'd146-r3-docker-explorer-reopen/1'
            and explorer['Explorer_parent_observed'] is True and explorer['Linux_pipe_present'] is True
            and explorer['processes'] and all(row['in_any_job'] is False and row['parent_name'] == 'explorer.exe'
            for row in explorer['processes']), 'EXPLORER_REOPEN')
    transcript = _json(_read(root, TRANSCRIPT_REF))
    require(transcript['schema'] == 'd146-admin-historical-tool-transcript/1'
            and transcript['kind'] == 'tool-output-transcript-not-raw-process-receipt'
            and transcript['not_native_helper_evidence'] is True
            and transcript['original_PIDs_recorded'] is False and transcript['Job_exit_metrics_recorded'] is False
            and [row['ordinal'] for row in transcript['commands']] == [2, 3]
            and all(type(row['exit_code_observed']) is int and row['exit_code_observed'] == 0 for row in transcript['commands'])
            and transcript['commands'][1]['stdout_ref'] == refs[STARTUP + '/command-03.stdout.log'], 'TRANSCRIPT_LAYER')


def _observation(root, observation_ref, intents):
    value = _json(_read(root, observation_ref))
    require(set(value) == {'Docker_commands', 'Docker_startup_has_container_launch_record', 'available_bytes',
        'executable', 'historical_PIDs_reconstructed', 'native_launch_count', 'observer', 'original_argv',
        'project_tests', 'schema', 'snapshots', 'target_starts'}, 'OBSERVATION_FIELDS')
    require(value['schema'] == 'd146-r3-admin-process-observation/1'
            and value['observer'] == 'M normal-host psutil read-only' and value['original_argv'] == list(ARGV)
            and value['historical_PIDs_reconstructed'] is False
            and all(type(value[key]) is int and value[key] == 0
                    for key in ('Docker_commands', 'native_launch_count', 'project_tests', 'target_starts'))
            and value['Docker_startup_has_container_launch_record'] is False, 'OBSERVATION_IDENTITY')
    exe = value['executable']
    require(set(exe) == {'path', 'bytes', 'sha256'} and exe['path'].replace('\\', '/') == EXE
            and type(exe['bytes']) is int and exe['bytes'] == 44922800 and exe['sha256'] == EXE_SHA, 'OBSERVATION_EXECUTABLE')
    require(type(value['available_bytes']) is int and value['available_bytes'] >= 0, 'OBSERVATION_MEMORY')
    snapshots = value['snapshots']
    require(type(snapshots) is list and len(snapshots) == 2, 'OBSERVATION_COUNT')
    times = []
    for row in snapshots:
        require(set(row) == {'observed_at', 'docker_cli_processes', 'unreadable_processes'}
                and row['docker_cli_processes'] == [] and row['unreadable_processes'] == [], 'CURRENT_PROCESS_UNKNOWN_OR_ACTIVE')
        times.append(_time(row['observed_at']))
    require(times[0] < times[1] and times[0] > _time(intents[-1]['started_at']), 'OBSERVATION_ORDER')


def resolution_document(root, process_observation_ref):
    """M可据此独占写新JSON；事实校验先完成，不能把未满足条件写成已关闭。"""
    refs, intents = _sources(root)
    _completion(root, refs)
    _observation(root, process_observation_ref, intents)
    return {'schema': 'd146-admin-management-resolution/1', 'tool_version': VERSION,
        'classification': 'five_completed_non_container_management_commands', 'startup_directory': STARTUP,
        'source_inventory_ref': dict(INVENTORY_REF), 'historical_transcript_ref': dict(TRANSCRIPT_REF),
        'process_observation_ref': dict(process_observation_ref),
        'intent_refs': [refs[name] for name in INTENT_PATHS],
        'record_refs': {name: refs[STARTUP + '/' + name + '.json'] for name in ('health', 'graceful-stop', 'result', 'explorer-reopen')},
        'stream_refs': [{'ordinal': i, 'stdout_ref': refs[STARTUP + '/' + stem + '.stdout.log'],
                         'stderr_ref': refs[STARTUP + '/' + stem + '.stderr.log']} for i, stem in enumerate(STREAMS, 1)],
        'original_source_refs': [refs[name] for name in sorted(refs)],
        'synchronous_management_commands': 5, 'native_helper_proof': False, 'historical_PID_proof': False,
        'evidence_layer': 'saved_synchronous_outputs_plus_current_complete_CLI_observations_not_native_helper_receipts',
        'budget': {'before': 42, 'management_commands': 5, 'cumulative_after': 47, 'commands_deducted': False},
        'admin_wall_charge': {'seconds': math.ceil((_time(intents[-1]['started_at']) - _time(intents[0]['started_at'])).total_seconds() + 30),
            'method': 'ceil(last_intent_start_minus_first_intent_start_plus_30_seconds)',
            'last_info_timeout_seconds': 30, 'actual_elapsed_seconds_claimed': False, 'charge_once': True},
        'unknown_or_other_intents_ignored': False}


def validate(root, resolution_ref):
    """只把五个精确原intent交给原资源门known集合；其他资源判据必须照旧运行。"""
    require(resolution_ref['path'] == RESOLUTION_PATH, 'RESOLUTION_PATH')
    value = _json(_read(root, resolution_ref))
    expected = resolution_document(root, value.get('process_observation_ref'))
    encoded = lambda item: json.dumps(item, ensure_ascii=False, sort_keys=True, separators=(',', ':'), allow_nan=False)
    require(encoded(value) == encoded(expected), 'RESOLUTION_CONTENT')
    return tuple(_path(root, name).resolve() for name in INTENT_PATHS)


def charge_seconds(root, resolution_ref):
    """五管理命令保守预算收费，只供新协调器加一次；不是伪造历史实际耗时。"""
    validate(root, resolution_ref)
    return _json(_read(root, resolution_ref))['admin_wall_charge']['seconds']


def dependency_refs(root, resolution_ref):
    """冻结调用方必须连同原始证据和当前观察一起绑定；不是只冻结accepted声明。"""
    validate(root, resolution_ref)
    rows = {resolution_ref['path']: dict(resolution_ref)}
    def walk(value):
        if type(value) is dict:
            if set(value) == {'path', 'bytes', 'sha256'}:
                _read(root, value)
                require(value['path'] not in rows or rows[value['path']] == value, 'MIXED_DEPENDENCY')
                rows[value['path']] = value
            else:
                for item in value.values():
                    walk(item)
        elif type(value) is list:
            for item in value:
                walk(item)
    walk(_json(_read(root, resolution_ref)))
    return tuple(rows[name] for name in sorted(rows))
