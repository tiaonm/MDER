"""原I3接续外层：D盘只放临时数据，C盘证据和原资源判据不迁移。"""
from pathlib import Path
from unittest.mock import patch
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
from verification.d129 import acceptance as previous
from verification.d132.scratch import ScratchLease

HOME = ROOT / 'runtime/d132'
BINDING = ROOT / 'runtime/d133/actual-binding.json'
POLICY = HOME / 'scratch-policy.json'


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(c.encoded(value))


def check_binding():
    value = json.loads(BINDING.read_bytes())
    if value['version'] != '0.34.0rc7':
        raise ValueError('D132_BINDING_VERSION')
    for row in value['files'] + value['inputs']:
        native.verify_ref(row)
    scope = previous.checked_scope()
    policy = json.loads(POLICY.read_bytes())
    if (policy.get('schema') != 'd132-scratch-policy/1'
            or policy.get('base') != 'D:/SecurityRuns'
            or policy.get('source_and_evidence_location') != 'original_C_workspace'
            or policy.get('C_reserve_bytes') != scope['budget']['disk_reserve_bytes']
            or policy.get('D_reserve_bytes') != 2147483648):
        raise ValueError('D132_SCRATCH_POLICY_CHANGED')
    return scope, policy


def process_observer(started, original_pids, original_threads):
    """只核有归属依据的使用者；无关系统PID未知不升级为本轮自有未知。"""
    def observe(lease):
        live, unknown, ignored = [], [], []
        own_pid = os.getpid()
        owned = {own_pid}
        needle = str(lease.path).replace('\\', '/').rstrip('/').casefold()
        def identity(pid, born=None, parent=None):
            return {'pid': pid, 'create_time': born, 'ppid': parent}
        def points_to_lease(argument):
            # 目录边界必须闭合；相邻run-id前缀或无关参数内容不算本轮路径。
            text = str(argument).replace('\\', '/').casefold()
            start = text.find(needle)
            while start >= 0:
                end = start + len(needle)
                before = start == 0 or text[start - 1] in "= /\t\"'"
                after = end == len(text) or text[end] in "/ :\t\"'"
                if before and after:
                    return True
                start = text.find(needle, start + 1)
            return False
        # 根枚举失败仍然hold；但具体子进程已消失不是“其他进程都未知”。
        try:
            children = psutil.Process().children(recursive=True)
        except BaseException as error:
            children = []
            unknown.append({'reason': 'owned_children_enumeration_failed', 'error': type(error).__name__})
        for child in children:
            pid = getattr(child, 'pid', None)
            if type(pid) is int:
                owned.add(pid)
            try:
                if child.is_running():
                    live.append({'pid': pid, 'reason': 'live_descendant', 'association': 'actual_descendant'})
                else:
                    ignored.append({'pid': pid, 'reason': 'known_descendant_exited'})
            except psutil.NoSuchProcess:
                ignored.append({'pid': pid, 'reason': 'known_descendant_exited_during_observation'})
            except BaseException as error:
                unknown.append({'pid': pid, 'reason': 'owned_child_state_unreadable',
                                'association': 'actual_descendant', 'error': type(error).__name__})
        try:
            count = 0
            for process in psutil.process_iter(['pid', 'ppid', 'create_time', 'cmdline']):
                count += 1
                if count > 4096:
                    unknown.append({'reason': 'process_observation_budget'})
                    break
                pid = getattr(process, 'pid', None)
                try:
                    item = process.info
                except psutil.NoSuchProcess as error:
                    ignored.append({'pid': pid if pid is not None else error.pid,
                                    'reason': 'process_exited_during_observation'})
                    continue
                except BaseException as error:
                    target = unknown if pid in owned else ignored
                    target.append({'pid': pid, 'reason': 'owned_metadata_unreadable' if pid in owned
                                   else 'unrelated_metadata_unreadable_no_owner_evidence',
                                   'association': 'actual_descendant' if pid in owned else 'none',
                                   'error': type(error).__name__})
                    continue
                if type(item) is not dict or type(item.get('pid')) is not int:
                    unknown.append({'pid': pid, 'reason': 'process_row_identity_missing'})
                    continue
                pid = item['pid']
                if pid == own_pid:
                    continue
                parent = item.get('ppid')
                born = item.get('create_time')
                facts = identity(pid, born, parent)
                association = 'actual_descendant' if pid in owned else 'owned_parent' if parent in owned else None
                command = item.get('cmdline')
                if command is None:
                    # None本身不证明安全：有父子/后代事实的一律unknown；无关联只记忽略依据。
                    if association:
                        unknown.append({**facts, 'reason': 'owned_process_command_unreadable',
                                        'association': association})
                    elif pid not in original_pids or born is not None and born >= started:
                        ignored.append({**facts, 'reason': 'unrelated_unreadable_no_owner_evidence',
                                        'association': 'none'})
                elif type(command) not in (list, tuple):
                    if association:
                        unknown.append({**facts, 'reason': 'owned_command_shape_unknown',
                                        'association': association})
                    else:
                        ignored.append({**facts, 'reason': 'unrelated_command_shape_no_owner_evidence'})
                elif any(points_to_lease(arg) for arg in command):
                    # 即使该PID在启动前已存在，准确lease路径命中也不能被基线集合豁免。
                    live.append({**facts, 'reason': 'scratch_path_in_live_command',
                                 'association': 'exact_lease_path'})
                elif association:
                    live.append({**facts, 'reason': 'live_owned_process', 'association': association})
                elif pid not in original_pids or born is not None and born >= started:
                    ignored.append({**facts, 'reason': 'unrelated_process_no_owner_evidence', 'association': 'none'})
        except BaseException as error:
            # 全枚举失败不同于上面的单个已退出PID：不能把未扫描的剩余对象当空集。
            unknown.append({'reason': 'process_enumeration_incomplete', 'error': type(error).__name__})
        try:
            for thread in threading.enumerate():
                if thread.ident not in original_threads and thread.is_alive():
                    unknown.append({'reason': 'new_owned_thread_still_alive', 'name': thread.name,
                                    'association': 'same_coordinator_process'})
        except BaseException as error:
            unknown.append({'reason': 'thread_observation_failed', 'error': type(error).__name__})
        return {'released': not live and not unknown, 'unknown': bool(unknown),
                'owned_live': live, 'diagnostics': unknown, 'ignored': ignored,
                'ownership_basis': 'actual_descendants_or_owned_parent_or_exact_lease_path'}
    return observe


def resource_proof(entry_called):
    if not entry_called:
        return {'released': True, 'reason': 'acceptance_not_called_no_child_started'}
    try:
        native.assert_native_resources_released()
        if task_records.has_retained_responsibility(ROOT):
            return {'released': False, 'reason': 'retained_task_responsibility'}
        return {'released': True, 'reason': 'native_and_task_original_release_records_closed'}
    except BaseException as error:
        return {'released': False, 'reason': 'resource_record_check_failed',
                'error': type(error).__name__ + ':' + str(error)}


def main():
    HOME.mkdir(parents=True, exist_ok=True)
    output = HOME / ('run-' + time.strftime('%Y%m%d-%H%M%S-') + uuid.uuid4().hex[:6])
    output.mkdir(exist_ok=False)
    value = {'schema': 'd132-scratch-acceptance/1', 'passed': False, 'status': 'not_started',
             'source_execution': False, 'model_calls': 0, 'temporary_only_on_D': True}
    lease = lock = None
    code, entry_called, execution_saved = 1, False, False
    core_exit_code = None
    outer_failure = False
    before = set(native.HOME.glob('run-*/result.json'))
    try:
        lock = (HOME / 'launcher.lock').open('a+b')
        if not lock.tell():
            lock.write(b'0'); lock.flush()
        lock.seek(0); msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        scope, policy = check_binding()
        c_free, d_free = shutil.disk_usage(ROOT).free, shutil.disk_usage('D:/').free
        value['disk_preflight'] = {'C_free_bytes': c_free, 'D_free_bytes': d_free,
                                  'C_minimum_bytes': policy['C_reserve_bytes'],
                                  'D_minimum_bytes': policy['D_reserve_bytes']}
        # 证据/DB仍写C；不能只检查D后绕过C预留。这里准确报磁盘，不再误提示内存。
        if c_free < policy['C_reserve_bytes'] or d_free < policy['D_reserve_bytes']:
            value['status'] = 'blocked_disk_C' if c_free < policy['C_reserve_bytes'] else 'blocked_disk_D'
            code = 2
        else:
            started = time.time()
            pids = set(psutil.pids())
            threads = {thread.ident for thread in threading.enumerate()}
            lease = ScratchLease(ROOT, observer=process_observer(started, pids, threads))
            value['scratch'] = {'path': str(lease.path), 'run_id': lease.run_id,
                                'receipts': str(lease.receipt_directory)}
            print('本轮临时目录：' + str(lease.temp) + '；结果/日志仍保留在原项目。', flush=True)
            # 不碰原D129范围或算法，原38签名不因新外层/启动器而改变。
            with lease.environment(), patch.object(previous, 'BINDING', BINDING):
                entry_called = True
                code = previous.main()
                core_exit_code = code
            value['status'] = 'acceptance_returned'
    except BaseException as error:
        # 内层0不能掩盖环境退出/包装器自身异常；该失败状态不再被inner.status覆盖。
        outer_failure = True
        code = 1
        value.update(status='failed', error=type(error).__name__ + ':' + str(error),
                     traceback=traceback.format_exc())
    finally:
        try:
            added = sorted(set(native.HOME.glob('run-*/result.json')) - before)
            value['acceptance_results'] = [native.ref(path) for path in added]
            inner = json.loads(added[0].read_bytes()) if len(added) == 1 else None
            if inner is not None and not outer_failure:
                value['status'] = inner['status']
            proof = resource_proof(entry_called)
            value['resources'] = proof
            # 分析失败时临时目录可能有尚未分类的浏览器失败材料，整份保留，不静默删证据。
            evidence_safe = not entry_called or inner is not None and (
                inner.get('passed') is True or inner.get('status') in
                ('blocked_resource', 'blocked_budget', 'blocked_environment', 'preflight_only'))
            value['core_acceptance_passed'] = bool(inner is not None and inner.get('passed') is True)
            value['outer_failure'] = outer_failure
            # 内层验收返回值与外层清理退出码分别保存，不能用后续code3回写内层0。
            put(output / 'execution.json', {**value, 'acceptance_exit_code': core_exit_code})
            execution_saved = True
            if lease is not None:
                value['scratch_cleanup'] = lease.cleanup(resources_released=proof['released'],
                                                         evidence_saved=evidence_safe and execution_saved)
            clean = lease is None or value['scratch_cleanup'].get('deleted') is True
            value['scratch_cleanup_complete'] = clean
            value['passed'] = bool(not outer_failure and code == 0 and inner is not None
                                   and inner.get('passed') is True and clean)
            if code == 0 and not clean:
                value['status'] = 'scratch_retained_pending_cleanup'; code = 3
            value['acceptance_exit_code'] = core_exit_code
            value['launcher_exit_code'] = code
            value['Docker_commands_cumulative'] = native.docker_count()
            put(output / 'result.json', value)
            print(json.dumps({'passed': value['passed'], 'status': value['status'],
                              'result': str(output / 'result.json')}, ensure_ascii=False), flush=True)
        except BaseException as error:
            code = 1
            print('临时目录保留：收尾记录未能完整保存；' + type(error).__name__ + ':' + str(error), flush=True)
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
