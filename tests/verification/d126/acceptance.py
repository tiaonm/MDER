"""唯一启动器的I3协调入口：先核制品，再按15/23/真实来源顺序执行并保留全部原件。"""
from pathlib import Path
import argparse
import contextlib
import json
import msvcrt
import os
import sys
import time
import traceback
import uuid
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'): sys.path.insert(0, str(ROOT / part))
from verification.d126 import native
from product_console.security import contracts as c, task_records, native_container

HOME = ROOT / 'runtime/d126'
# 修订后独立冻结，rc1资源阻断及其全部制品保持可还原，不回写原绑定。
BINDING = HOME / 'actual-binding-r2.json'


def check_binding():
    doc = json.loads(BINDING.read_bytes())
    if doc['schema'] != 'd126-I3-delivery-binding/1': raise ValueError('D126_BINDING_SCHEMA')
    for row in doc['files'] + doc['inputs']: native.verify_ref(row)
    return doc


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--agent', action='store_true')
    parser.add_argument('--i3', action='store_true')
    parser.add_argument('--preflight-only', action='store_true')
    args = parser.parse_args()
    if args.agent and not args.i3: parser.error('助手执行须明确 --agent --i3；不启动目标或产品模型。')
    output = HOME / ('run-' + time.strftime('%Y%m%d-%H%M%S-') + uuid.uuid4().hex[:6])
    output.mkdir(parents=True, exist_ok=False)
    result = {'schema': 'd126-i3-acceptance/1', 'passed': False, 'status': 'not_started', 'steps': [],
        'source_execution': False, 'target_applications_started': False, 'model_calls': 0,
        'image_builds': 0, 'production_admission': False, 'independent_holdout': False,
        'automatic_retries': 0, 'new_native_cases': 0}
    lock = None
    try:
        lock = (HOME / 'acceptance.lock').open('a+b')
        if not lock.tell(): lock.write(b'0'); lock.flush()
        lock.seek(0); msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        check_binding(); result['binding'] = native.ref(BINDING)
        native.scope()
        native.assert_native_resources_released()
        if task_records.has_retained_responsibility(ROOT):
            raise ValueError('D126_PRIOR_TASK_RESOURCE_RESPONSIBILITY')
        for path in HOME.glob('run-*/result.json'):
            previous = json.loads(path.read_bytes())
            if previous.get('passed') and previous.get('binding') == result['binding']:
                result.update(passed=True, status='already_complete', original_result=native.ref(path))
                return 0
        gate = native.gate(); native.put(output / 'preflight.json', gate)
        if args.preflight_only:
            result.update(status='preflight_only', preflight=gate)
            return 0
        # 手动入口等待用户正常退出闲置Codex；不替用户关闭程序、Docker、WSL或代理。
        deadline = time.monotonic() + (0 if args.agent else 900)
        while gate['state'] == 'blocked_resource' and time.monotonic() < deadline:
            print('Available %.2f GiB; original minimum is 4 GiB. Keep Docker/proxy; close unused Codex normally.' %
                  (gate['available_memory_bytes'] / 1073741824), flush=True)
            time.sleep(5); gate = native.gate()
        native.put(output / 'dispatch-gate.json', gate)
        if gate['state'] != 'ready':
            result.update(status=gate['state'], preflight=gate)
            return 2
        if 'dockerDesktopLinuxEngine' not in os.listdir('\\\\.\\pipe\\'):
            result['status'] = 'blocked_environment'
            raise ValueError('D126_FIXED_LINUX_ENGINE_NOT_RUNNING')
        health_dir = output / 'health'; health_dir.mkdir()
        descriptor = native.scope()[0]['groups'][0]['candidate']
        health = native.MeteredDocker(ROOT, health_dir, descriptor['docker_sha256'])
        linux = health.require(health.command(['info', '--format', '{{json .OSType}}']))
        if json.loads(linux['out']) != 'linux': raise ValueError('D126_LINUX_ENGINE_REQUIRED')
        image = json.loads(health.require(health.command(['image', 'inspect', descriptor['image_id']]))['out'])
        if len(image) != 1 or image[0]['Id'] != descriptor['image_id']:
            raise ValueError('D126_FIXED_IMAGE_UNAVAILABLE_NO_PULL')
        print('I3 native: new engine code + original I2 package 15, then strict I3 package 23.', flush=True)
        with patch.object(native_container, 'DockerCommands', native.MeteredDocker):
            child = native.run(output)
        result['steps'].append({'name': 'native_compat15_strict23', 'passed': child['passed'],
                                'result': native.ref(output / 'native-result.json')})
        result['new_native_cases'] = sum(r.get('execution') == 'new_real_native_run' for r in child['cases'])
        if not child['passed']:
            result['status'] = child['status']
            return 1
        from verification.d126 import platform
        platform_output = HOME / ('platform-run-' + time.strftime('%Y%m%d-%H%M%S-') + uuid.uuid4().hex[:6])
        # 子模块自己独占创建结果目录；控制器日志放父Run，不能先mkdir后触发WinError183。
        with (output / 'platform.stdout').open('x', encoding='utf8') as stdout, \
             (output / 'platform.stderr').open('x', encoding='utf8') as stderr, \
             contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr), \
             patch.object(native_container, 'DockerCommands', native.MeteredDocker):
            returned = platform.run(platform_output)
        report_path = platform_output / 'result.json'
        report = json.loads(report_path.read_bytes())
        result['steps'].append({'name': 'real_source_effects_and_UI', 'passed': report['passed'],
                                'result': native.ref(report_path), 'return_value': returned})
        if not report['passed']:
            result['status'] = report.get('status', 'failed')
            return 1
        check_binding(); native.scope()
        result.update(passed=True, status='passed')
        return 0
    except Exception as exc:
        if result['status'] == 'not_started': result['status'] = 'failed'
        result['error'] = type(exc).__name__ + ':' + str(exc)
        native.put(output / 'failure.json', {'traceback': traceback.format_exc()})
        return 1
    finally:
        if lock:
            try: lock.seek(0); msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError: pass
            lock.close()
        result['Docker_commands_cumulative'] = native.docker_count()
        native.put(output / 'result.json', result)
        print(json.dumps({'passed': result['passed'], 'status': result['status'],
                          'result': str(output / 'result.json')}, ensure_ascii=False), flush=True)


if __name__ == '__main__': raise SystemExit(main())
