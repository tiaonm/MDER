"""独立源码工程评估入口：不登记平台项目、不启动目标，不颁发独立准确率。"""
from pathlib import Path
import json
import msvcrt
import os
import shutil
import sys
import threading
import time
import traceback
import uuid

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))
import psutil
from product_console.security import contracts as c, task_records
from verification.d126 import native
from verification.d132.scratch import ScratchLease
from verification.d132.acceptance import process_observer
from verification.d134.acquire import HOME, put, ref
from verification.d134 import runner, report

BINDING = HOME / 'actual-binding.json'


def resource_gate(scope):
    """既定资源门原样保留；新材料取件成功不等于具备实际分析条件。"""
    budget = scope['budget']
    actual = {'C_free_bytes': shutil.disk_usage(ROOT).free,
              'D_free_bytes': shutil.disk_usage('D:/').free,
              'available_memory_bytes': psutil.virtual_memory().available}
    required = {'C_free_bytes': budget['C_reserve_bytes'],
                'D_free_bytes': budget['D_reserve_bytes'],
                'available_memory_bytes': budget['host_minimum_bytes']}
    blockers = [name for name in required if actual[name] < required[name]]
    return {'state': 'blocked_resource' if blockers else 'ready',
            'actual': actual, 'required': required, 'blockers': blockers}


def checked_scope():
    binding = json.loads(BINDING.read_bytes())
    if binding.get('version') != '0.35.0rc1':
        raise ValueError('D134_BINDING_VERSION')
    for row in binding['files'] + binding['inputs']:
        native.verify_ref(row)
    scope = json.loads(native.verify_ref(binding['scope']).read_bytes())
    if scope.get('platform_import') is not False or scope.get('source_capacity_change') is not False:
        raise ValueError('D134_NOT_A_PLATFORM_INTAKE_AUTHORIZATION')
    return scope


def released():
    """准确读取自有运行回执；不因命令返回或空列表就释放已派发责任。"""
    native.assert_native_resources_released()
    if task_records.has_retained_responsibility(ROOT):
        return False
    for intent in HOME.glob('run-*/projects/*/launch-intent.json'):
        directory = intent.parent
        request = json.loads((directory / 'request.json').read_bytes())
        if not runner.release_proof(directory, request)['released']:
            return False
    # 健康查询只有helper，不应被错误要求提供“容器已移除”回执；未知helper仍hold。
    for path in HOME.glob('run-*/health/management'):
        if any(path.glob('*.intent.json')):
            try:
                runner.validate_helpers(path.parent, success_required=False)
            except Exception:
                return False
    # 项目管理命令缺派发意图是孤立责任，不能当作健康查询或空项目释放。
    for path in HOME.glob('run-*/projects/*/management'):
        if any(path.glob('*.intent.json')) and not (path.parent / 'launch-intent.json').is_file():
            return False
    return True


def main():
    out = HOME / ('run-' + time.strftime('%Y%m%d-%H%M%S-') + uuid.uuid4().hex[:6])
    out.mkdir(parents=True, exist_ok=False)
    result = {'schema': 'd134-independent-acceptance/1', 'version': '0.35.0rc1',
              'passed': False, 'status': 'not_started', 'projects': [],
              'platform_import': False, 'source_capacity_changed': False,
              'source_execution': False, 'target_starts': 0, 'model_calls': 0,
              'independent_accuracy_accepted': False, 'production_admission': False}
    lease = lock = None
    code, evidence_saved = 1, False
    try:
        lock = (HOME / 'launcher.lock').open('a+b')
        if not lock.tell():
            lock.write(b'0'); lock.flush()
        lock.seek(0); msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        scope = checked_scope()
        result['scope'] = ref(HOME / 'evaluation-scope.json')
        gate = resource_gate(scope)
        # 只有内存不足时允许退出闲置Codex后沿唯一启动器等待，磁盘不足不启动任何服务。
        deadline = time.monotonic() + 300
        while gate['blockers'] == ['available_memory_bytes'] and time.monotonic() < deadline:
            print('可用内存 %.2f GiB，等待原4GiB；保持Docker/代理，自行正常退出闲置Codex。' %
                  (gate['actual']['available_memory_bytes'] / 2**30), flush=True)
            time.sleep(5)
            gate = resource_gate(scope)
        put(out / 'resource-preflight.json', gate)
        result['resource_preflight'] = gate
        if gate['state'] != 'ready':
            result['status'] = gate['state']; code = 2
        elif not released():
            result['status'] = 'retained_resource_responsibility'; code = 2
        else:
            lease = ScratchLease(ROOT, observer=process_observer(time.time(), set(psutil.pids()),
                                {t.ident for t in threading.enumerate()}))
            result['scratch'] = {'run_id': lease.run_id, 'path': str(lease.path)}
            with lease.environment():
                # 执行器只接受HOME下的准确新run目录；外层与原生组各有自己的结果，不覆盖。
                native_out = HOME / ('run-native-' + out.name.removeprefix('run-'))
                execution = runner.run(native_out, scope)
                put(out / 'native-execution.json', execution)
                result['native_execution'] = ref(out / 'native-execution.json')
                result['status'] = execution.get('status', execution.get('state', 'failed'))
                if execution.get('passed') is True:
                    names = [row['name'] for row in execution['projects']]
                    if len(names) != len(scope['projects']) or set(names) != {p['name'] for p in scope['projects']}:
                        raise ValueError('D134_EMPTY_OR_DIFFERENT_PROJECT_EXECUTION')
                    for row in execution['projects']:
                        project = next(p for p in scope['projects'] if p['name'] == row['name'])
                        comparison = report.compare_project(Path(row['directory']), project, scope['workspace'])
                        target = out / ('reference-' + row['name'] + '.json')
                        put(target, comparison)
                        result['projects'].append({'name': row['name'], 'report': ref(target),
                                                   'technical_execution_passed': True})
                    result.update(status='reference_execution_completed_not_accuracy_admission', passed=True)
                    code = 0
                else:
                    code = 2 if result['status'].startswith('blocked') else 1
    except BaseException as error:
        result.update(status='failed', passed=False, error_type=type(error).__name__,
                      error=str(error), traceback=traceback.format_exc())
        code = 1
    finally:
        try:
            # 先耐久保存本轮事实；异常时临时材料可能是证据，不能宣称可删。
            put(out / 'execution.json', result)
            evidence_saved = True
            result['resources_released'] = released()
            if lease is not None:
                clean = lease.cleanup(resources_released=result['resources_released'],
                                      evidence_saved=evidence_saved and result['passed'])
                result['scratch_cleanup'] = clean
                if clean['deleted'] is not True:
                    result.update(passed=False, status='scratch_retained_pending_cleanup')
                    if code == 0:
                        code = 3
            result['launcher_exit_code'] = code
            put(out / 'result.json', result)
            print(json.dumps({'status': result['status'], 'execution_passed': result['passed'],
                              'independent_accuracy_accepted': False,
                              'result': str(out / 'result.json')}, ensure_ascii=False), flush=True)
        except BaseException as error:
            code = 1
            print('收尾记录异常，保留本轮原件及可能的临时目录：' + type(error).__name__, flush=True)
        finally:
            if lock is not None:
                try:
                    lock.seek(0); msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
                lock.close()
    return code


if __name__ == '__main__':
    raise SystemExit(main())
