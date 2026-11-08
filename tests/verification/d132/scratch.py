"""单轮 D 盘临时目录：只删除已闭合、已保存证据的准确 lease，不移动结果原件。"""
from contextlib import contextmanager
import ctypes
from ctypes import wintypes
from datetime import datetime, timezone
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
import threading
import uuid


DISK_ROOT = Path('D:/SecurityRuns')
MAX_ENTRIES = 100000
_ENVIRONMENT_LOCK = threading.Lock()


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf8')


def digest(raw):
    return sha256(raw).hexdigest()


def require(condition, code):
    if not condition:
        raise ValueError('RUN_SCRATCH_' + code)


def ordinary(path):
    """缺目标也核所有已存在祖先，不能借 junction/断链绕开固定盘根。"""
    path = Path(path).absolute()
    # is_relative_to仅词法比较；先拒绝..、ADS和Windows名称别名，不先mkdir再发现越界。
    for name in path.parts[1:]:
        safe_name(name)
    for part in (path, *path.parents):
        try:
            info = part.lstat()
        except FileNotFoundError:
            continue
        # dangling junction的exists可能为False；直接lstat，其他读取错误不能当作无链接。
        require(not stat.S_ISLNK(info.st_mode)
                and not getattr(info, 'st_file_attributes', 0) & 1024, 'REPARSE_PATH')
    return path


def safe_name(name):
    require(type(name) is str and name not in ('', '.', '..')
            and not any(ord(char) < 32 for char in name)
            and not any(char in name for char in ':\\/')
            and name.rstrip(' .') == name, 'UNSAFE_NAME')
    require(not re.fullmatch(r'(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?', name, re.I),
            'UNSAFE_NAME')


def no_named_streams(path):
    """普通枚举看不到NTFS命名流；单独核流名，读取失败不当无ADS。"""
    require(os.name == 'nt', 'WINDOWS_STREAM_CHECK_REQUIRED')
    class StreamData(ctypes.Structure):
        _fields_ = [('size', ctypes.c_longlong), ('name', ctypes.c_wchar * 296)]
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.FindFirstStreamW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD,
                                       ctypes.POINTER(StreamData), wintypes.DWORD]
    kernel.FindFirstStreamW.restype = wintypes.HANDLE
    kernel.FindNextStreamW.argtypes = [wintypes.HANDLE, ctypes.POINTER(StreamData)]
    kernel.FindNextStreamW.restype = wintypes.BOOL
    kernel.FindClose.argtypes = [wintypes.HANDLE]
    kernel.FindClose.restype = wintypes.BOOL
    data = StreamData()
    handle = kernel.FindFirstStreamW(str(path), 0, ctypes.byref(data), 0)
    if handle == ctypes.c_void_p(-1).value:
        require(ctypes.get_last_error() == 38, 'STREAM_CHECK_UNKNOWN')
        return
    try:
        while True:
            require(data.name == '::$DATA', 'NAMED_STREAM')
            if not kernel.FindNextStreamW(handle, ctypes.byref(data)):
                require(ctypes.get_last_error() == 38, 'STREAM_CHECK_UNKNOWN')
                break
    finally:
        kernel.FindClose(handle)


def save(path, raw):
    with ordinary(path).open('xb') as stream:
        stream.write(raw if type(raw) is bytes else encoded(raw))
        stream.flush()
        os.fsync(stream.fileno())


def check_remover_encoding(path):
    """实际使用powershell.exe5.1，含中文脚本必须BOM标UTF8，不借ACP猜编码。"""
    path = ordinary(path)
    raw = path.read_bytes()
    require(raw.startswith(b'\xef\xbb\xbf'), 'REMOVER_UTF8_BOM_REQUIRED')
    text = raw.decode('utf-8-sig', errors='strict')
    require(not text.startswith('\ufeff'), 'REMOVER_DUPLICATE_BOM')
    return path


@contextmanager
def exclusive(path):
    """跨线程/进程独占一个字节；PS 删除阶段改由同文件的 Share.None 再次独占。"""
    import msvcrt
    path = ordinary(path)
    with path.open('r+b') as stream:
        stream.seek(0)
        try:
            msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as error:
            raise ValueError('RUN_SCRATCH_LOCK_BUSY') from error
        try:
            yield
        finally:
            stream.seek(0)
            msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)


class ScratchLease:
    """D 上只有临时 lease；意图、owner 前像及清理回执始终新增到 C 侧工作区。"""
    def __init__(self, workspace, receipt_directory=None, *, base=None, observer=None, remover=None):
        self.workspace = ordinary(workspace).resolve()
        require(self.workspace.is_dir(), 'WORKSPACE_MISSING')
        # 与 PS 使用相同规范路径算法；不以 PID 或时间充当 workspace 身份。
        self.workspace_sha256 = digest(self.workspace.as_posix().rstrip('/').lower().encode('utf8'))
        approved_base = ordinary(DISK_ROOT / self.workspace_sha256[:16])
        require(base is None or ordinary(base) == approved_base, 'BASE_NOT_APPROVED')
        self._base = approved_base
        self.run_id = 'run-' + uuid.uuid4().hex
        self.nonce = uuid.uuid4().hex
        self._path = approved_base / self.run_id
        receipt_parent = ordinary(receipt_directory or self.workspace / 'runtime/d132/scratch')
        allowed = ordinary(self.workspace / 'runtime/d132')
        require(receipt_parent.is_relative_to(allowed), 'RECEIPT_OUTSIDE_WORKSPACE')
        self.receipt_directory = receipt_parent / self.run_id
        ordinary(self.receipt_directory).mkdir(parents=True, exist_ok=False)
        self._observer, self._remover = observer, remover
        self._active = False
        self._owner = {
            'schema': 'security-run-scratch-owner/1', 'workspace': str(self.workspace),
            'workspace_sha256': self.workspace_sha256, 'run_id': self.run_id, 'nonce': self.nonce,
            'lease_path': str(self.path), 'temporary_only': True, 'controller_pid': os.getpid(),
            'created_at': datetime.now(timezone.utc).isoformat(),
        }
        self._owner_raw = encoded(self._owner)
        self.owner_sha256 = digest(self._owner_raw)
        save(self.receipt_directory / 'intent.json', {**self._owner, 'owner_sha256': self.owner_sha256,
             'results_on_original_workspace': True, 'docker_wsl_proxy_changes': False})
        save(self.receipt_directory / 'owner.json', self._owner_raw)
        save(self.receipt_directory / 'lease.lock', b'0')
        # 在 C 侧意图与 owner 落盘后才写 D；部分创建失败留原件，不靠异常猜可删。
        ordinary(self._base).mkdir(parents=True, exist_ok=True)
        ordinary(self.path).mkdir(exist_ok=False)
        save(self.path / '.scratch-owner.json', self._owner_raw)
        ordinary(self.temp).mkdir()

    @property
    def path(self):
        return self._path

    @property
    def temp(self):
        return self.path / 'tmp'

    def _validate(self, *, tree=False):
        approved = ordinary(DISK_ROOT / self.workspace_sha256[:16])
        require(self._base == approved and self.path.parent == approved
                and self.path.name == self.run_id
                and re.fullmatch('run-[0-9a-f]{32}', self.run_id), 'LEASE_BOUNDARY')
        require(self.path != approved and self.path != ordinary(DISK_ROOT), 'LEASE_IS_ROOT')
        ordinary(self.path)
        require(self.path.is_dir(), 'LEASE_MISSING')
        for marker in (self.path / '.scratch-owner.json', self.receipt_directory / 'owner.json'):
            raw = ordinary(marker).read_bytes()
            require(raw == self._owner_raw and digest(raw) == self.owner_sha256, 'OWNER_CHANGED')
        require(self._owner['nonce'] == self.nonce and self._owner['lease_path'] == str(self.path)
                and self._owner['run_id'] == self.run_id, 'OWNER_BINDING')
        if tree:
            pending, seen = [self.path], 0
            while pending:
                directory = pending.pop()
                no_named_streams(directory)
                for item in directory.iterdir():
                    seen += 1
                    require(seen <= MAX_ENTRIES, 'TREE_LIMIT')
                    safe_name(item.name)
                    ordinary(item)
                    no_named_streams(item)
                    require(item.is_relative_to(self.path), 'TREE_ESCAPE')
                    if item.is_dir():
                        pending.append(item)
                    else:
                        require(stat.S_ISREG(item.stat().st_mode), 'SPECIAL_FILE')

    def validate(self, *, tree=False):
        """只读核身份/可选全树；不创建进程、不删除，供接线及实际探针回读。"""
        self._validate(tree=tree)
        return {'run_id': self.run_id, 'lease_path': str(self.path),
                'owner_sha256': self.owner_sha256, 'tree_checked': bool(tree)}

    @contextmanager
    def environment(self):
        """限本轮进程及其新子进程；不修改用户/系统环境变量。"""
        require(_ENVIRONMENT_LOCK.acquire(blocking=False), 'ENVIRONMENT_BUSY')
        old = {name: os.environ.get(name) for name in ('TEMP', 'TMP', 'TMPDIR')}
        old_tempdir = tempfile.tempdir
        try:
            with exclusive(self.receipt_directory / 'lease.lock'):
                self._validate()
                require(not self._active, 'ENVIRONMENT_BUSY')
                self._active = True
                try:
                    for name in old:
                        os.environ[name] = str(self.temp)
                    tempfile.tempdir = str(self.temp)
                    yield self
                finally:
                    self._active = False
        finally:
            for name, previous in old.items():
                if previous is None:
                    os.environ.pop(name, None)
                else:
                    os.environ[name] = previous
            tempfile.tempdir = old_tempdir
            _ENVIRONMENT_LOCK.release()

    def _absent(self):
        return not self.path.exists() and not self.path.is_symlink()

    def _run_removal(self, intent_sha256):
        script = check_remover_encoding(self.workspace / 'tools/maintenance/Remove-RunScratch.ps1')
        command = ['powershell.exe', '-NoProfile', '-NonInteractive', '-File', str(script),
                   '-WorkspaceRoot', str(self.workspace), '-RunId', self.run_id,
                   '-OwnerSha256', self.owner_sha256, '-IntentSha256', intent_sha256,
                   '-ReceiptDirectory', str(self.receipt_directory)]
        # 不通过 shell 拼接路径，不调用 Python rmtree；PS 内再次核根、owner和独占锁。
        return subprocess.run(command, cwd=self.workspace, capture_output=True, timeout=120,
                              creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))

    def cleanup(self, *, resources_released, evidence_saved, process_observer=None):
        """显式前提不成立一律保留；删除失败不自动重试，历史回执从不覆盖。"""
        result = {'schema': 'security-run-scratch-cleanup/1', 'run_id': self.run_id,
                  'lease_path': str(self.path), 'owner_sha256': self.owner_sha256,
                  'state': 'retained', 'deleted': False, 'reasons': [],
                  'resources_released': resources_released, 'evidence_saved': evidence_saved}
        attempt = self.receipt_directory / ('cleanup-attempt-' + uuid.uuid4().hex + '.json')
        observer = process_observer or self._observer
        try:
            require(type(resources_released) is bool and resources_released, 'RESOURCES_NOT_RELEASED')
            require(type(evidence_saved) is bool and evidence_saved, 'EVIDENCE_NOT_SAVED')
            require(not self._active, 'ENVIRONMENT_ACTIVE')
            with exclusive(self.receipt_directory / 'lease.lock'):
                self._validate(tree=True)
                require(observer is not None, 'PROCESS_OBSERVER_MISSING')
                # 先把原观察/异常落盘，再判是否可删；否则hold只剩泛因，无法核PID和归属。
                try:
                    observation = observer(self)
                    try:
                        encoded(observation)
                    except Exception as error:
                        observation = {'released': False, 'unknown': True, 'owned_live': [],
                            'diagnostics': [{'reason': 'observer_result_not_json',
                                             'result_type': type(observation).__name__,
                                             'error_type': type(error).__name__}]}
                except BaseException as error:
                    observation = {'released': False, 'unknown': True, 'owned_live': [],
                        # 任意异常正文可能带完整命令或秘密；保留类型/失败环节，不复写正文。
                        'diagnostics': [{'reason': 'observer_raised', 'error_type': type(error).__name__}]}
                result['process_observation'] = observation
                observation_path = self.receipt_directory / ('process-observation-' + uuid.uuid4().hex + '.json')
                observation_raw = encoded({'schema': 'security-run-scratch-process-observation/1',
                    'run_id': self.run_id, 'owner_sha256': self.owner_sha256, 'observation': observation})
                save(observation_path, observation_raw)
                result['process_observation_ref'] = {'path': str(observation_path),
                    'bytes': len(observation_raw), 'sha256': digest(observation_raw)}
                # 未知不是空集；空列表也必须同时有明确 released 及 unknown=false。
                require(type(observation) is dict and observation.get('released') is True
                        and observation.get('unknown') is False
                        and type(observation.get('owned_live')) is list
                        and not observation['owned_live'], 'PROCESS_STATE_UNKNOWN_OR_ACTIVE')
                intent = {**self._owner, 'owner_sha256': self.owner_sha256,
                          'resources_released': True, 'evidence_saved': True,
                          'process_observation': observation}
                intent_raw = encoded(intent)
                # 独占消费一次删除预算；PS失败也不拿同一lease静默再删一次。
                save(self.receipt_directory / 'cleanup-intent.json', intent_raw)
            runner = self._remover or (lambda lease, sha: lease._run_removal(sha))
            completed = runner(self, digest(intent_raw))
            stdout, stderr = completed.stdout or b'', completed.stderr or b''
            if type(stdout) is str: stdout = stdout.encode('utf8')
            if type(stderr) is str: stderr = stderr.encode('utf8')
            save(self.receipt_directory / 'cleanup-stdout.log', stdout)
            save(self.receipt_directory / 'cleanup-stderr.log', stderr)
            require(completed.returncode == 0, 'REMOVE_EXIT_NONZERO')
            observed = json.loads(stdout.decode('utf-8-sig'))
            require(type(observed) is dict and observed.get('schema') == 'security-run-scratch-removal/1'
                    and observed.get('run_id') == self.run_id and observed.get('deleted') is True
                    and observed.get('lease_path') == str(self.path), 'REMOVE_ACK_INVALID')
            with exclusive(self.receipt_directory / 'lease.lock'):
                require(self._absent(), 'REMOVE_ABSENCE_NOT_CONFIRMED')
            result.update(state='deleted', deleted=True)
        except Exception as error:
            result['reasons'].append(type(error).__name__ + ':' + str(error)[:400])
        result['receipt_path'] = str(attempt)
        save(attempt, result)
        return result
