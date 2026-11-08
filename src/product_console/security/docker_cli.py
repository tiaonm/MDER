# 有界本机Docker管理helper；每次命令先记意图，再在自有Windows Job内执行并保留原输出。
"""Bounded local Docker management; each helper has its own Windows Job.

No shell, remote endpoint, credential inheritance, arbitrary executable or
implicit pull. Unknown helper/capture responsibility is sticky for this run.
"""
import os
import hashlib
import re
from pathlib import Path
import subprocess
import threading
import time
import uuid
import psutil
from ..local_projects import ordinary, save_new
from ..store import timestamp
from .contracts import encoded, digest
from .windows_job import WindowsJob, DOCKER_PROFILE, profile_limits

DOCKER = Path(r"D:\Docker\Desktop\resources\bin\docker.exe")
ENDPOINT = "npipe:////./pipe/dockerDesktopLinuxEngine"
CREDENTIAL_POLICY = "docker-hub-anonymous/v1"


# 显式匿名Hub配置阻止发现宿主凭据helper，不填假口令，也不继承用户登录。
def anonymous_config_bytes():
    # An empty directory (or auths={}) still lets Docker discover wincred.
    # An explicit Hub auth record with NO credential fields selects anonymous
    # file-store lookup instead. This is not a dummy user/password or helper.
    return encoded({"auths": {"https://index.docker.io/v1/": {}},
                    "credsStore": "", "credHelpers": {}})


def verify_anonymous_config(path):
    path = ordinary(path)
    expected = anonymous_config_bytes()
    if path.stat().st_size != len(expected) or path.read_bytes() != expected:
        raise ValueError("DOCKER_PRIVATE_CONFIG_CHANGED")


# 仅对展示片段做已登记模式脱敏及有界截取，不把它声称通用秘密扫描。
def diagnostic_excerpt(raw):
    text = raw.decode("utf-8", errors="replace")
    text = re.sub(r"(?i)(authorization\s*[:=]\s*(?:bearer|basic)\s+)\S+", r"\1[redacted]", text)
    text = re.sub(r"(?i)([?&](?:token|access_token|password|secret)=)[^\s&]+", r"\1[redacted]", text)
    text = re.sub(r"(https?://)[^\s/@]+:[^\s/@]+@", r"\1[redacted]@", text)
    return "".join(c for c in text if ord(c) >= 32 or c in "\n\t")[-600:].strip()


class DockerCommandError(ValueError):
    def __init__(self, value):
        self.diagnostic = {"exit_code": value["exit_code"], "interrupted": value["interrupted"],
            "helper_exit_confirmed": value["helper_exit_confirmed"],
            "job_active_processes": value["job_active_processes"],
            "capture_complete": value["capture_complete"], "output_truncated": value["output_truncated"],
            "command_error": value["error"], "stderr_excerpt": diagnostic_excerpt(value.get("err", b"")),
            "management_directory": value.get("management_directory"),
            "stdout_ref": value["stdout"]["path"], "stderr_ref": value["stderr"]["path"]}
        detail = self.diagnostic["stderr_excerpt"] or value["error"] or value["interrupted"] or "退出/采集或Job清理未确认"
        super().__init__(f"DOCKER_COMMAND_UNCONFIRMED (exit={value['exit_code']}): {detail}")


def executable_sha():
    hasher=hashlib.sha256()
    with ordinary(DOCKER).open("rb") as stream:
        for block in iter(lambda:stream.read(1024*1024),b""): hasher.update(block)
    return hasher.hexdigest()


class DockerCommands:
    # 每个管理批次使用独立私有配置和命令序号，unknown一旦产生在本批保持。
    def __init__(self, root, directory, expected_executable_sha=None):
        self.root, self.directory = Path(root), ordinary(Path(directory))
        self.logs = ordinary(self.directory / "management")
        self.logs.mkdir(parents=True, exist_ok=True)
        self.config = ordinary(self.directory / "docker-config")
        self.config.mkdir(exist_ok=True)
        self.config_file = ordinary(self.config / "config.json")
        if not self.config_file.exists():
            save_new(self.config_file, anonymous_config_bytes())
        verify_anonymous_config(self.config_file)
        self.ordinal, self.unknown, self.index = 0, False, []
        self.run_id = uuid.uuid4().hex[:12]
        self.executable_sha = expected_executable_sha or (executable_sha() if DOCKER.is_file() else None)

    # 固定CLI摘要和本地端点，白名单环境、无shell；悬挂创建后记PID世代、绑定Job并接好采集，再恢复。
    # stdout／stderr有界保留但持续排空；超限、取消、期限与回调错误单独记录，不把ACK当helper退出。
    # finally等待自有进程、采集线程及Job空集；责任不明保持unknown，收尾回执与原输出按命令追加。
    def command(self, args, *, timeout=25, stdout_limit=512*1024,
                stderr_limit=1024*1024, tick=None, interrupt=None, cancel=None, input_bytes=None):
        if input_bytes is not None and (type(input_bytes) is not bytes or len(input_bytes) > 32*1024*1024):
            raise ValueError("DOCKER_STDIN_LIMIT")
        self.ordinal += 1
        stem = f"{self.run_id}-{self.ordinal:04d}"
        paths = [self.logs / (stem + ".stdout.log"), self.logs / (stem + ".stderr.log")]
        intent = {"arguments": list(args), "endpoint": ENDPOINT, "started_at": timestamp(),
                  "launch_intent": True, "job_name": "Local\\SemgrepHelper-" + uuid.uuid4().hex,
                  "job_profile": DOCKER_PROFILE, "job_limits": profile_limits(DOCKER_PROFILE),
                  "credential_policy": CREDENTIAL_POLICY,
                  "expected_private_config_sha256": digest(anonymous_config_bytes()),
                  "management_directory": str(self.logs)}
        save_new(self.logs / (stem + ".intent.json"), encoded(intent))
        if input_bytes is not None:
            save_new(self.logs / (stem + ".stdin-manifest.json"),
                     encoded({"bytes":len(input_bytes),"sha256":digest(input_bytes),"contents_persisted":False}))
        process = job = None
        readers, buffers = [], [bytearray(), bytearray()]
        complete, overflow, capture_error = [False, False], threading.Event(), threading.Event()
        interrupted, error, identity = None, None, None
        input_complete = [input_bytes is None]

        # 只记录stdin大小与摘要，不落输入正文；写入不足或关闭失败进入采集错误。
        def feed():
            try:
                if process.stdin.write(input_bytes) != len(input_bytes):
                    raise ValueError("DOCKER_STDIN_INCOMPLETE")
                process.stdin.flush()
                input_complete[0] = True
            except Exception:
                capture_error.set()
            finally:
                try: process.stdin.close()
                except Exception: capture_error.set()

        # 达到保留上限仍读空管道，标记截断；线程完成不等于容器已停止。
        def capture(pipe, index, maximum):
            try:
                with paths[index].open("xb") as output:
                    while block := pipe.read(65536):
                        retain = block[:max(0, maximum - len(buffers[index]))]
                        buffers[index].extend(retain); output.write(retain)
                        if len(retain) != len(block): overflow.set()
                    output.flush(); os.fsync(output.fileno())
                    complete[index] = True
            except Exception:
                capture_error.set()
            finally:
                pipe.close()

        try:
            if not ordinary(DOCKER).is_file(): raise ValueError("LOCAL_DOCKER_EXECUTABLE_MISSING")
            if executable_sha()!=self.executable_sha: raise ValueError("DOCKER_EXECUTABLE_CHANGED")
            verify_anonymous_config(self.config_file)
            env = {k:v for k,v in os.environ.items() if k.upper() in {"SYSTEMROOT", "WINDIR", "SYSTEMDRIVE"}}
            env.update({"PATH": str(DOCKER.parent) + os.pathsep + str(Path(os.environ["SystemRoot"])/"System32"),
                        "USERPROFILE": str(self.config), "HOME": str(self.config), "DOCKER_CONFIG": str(self.config)})
            job = WindowsJob(intent["job_name"], profile=DOCKER_PROFILE)
            process = subprocess.Popen([str(DOCKER), "--host", ENDPOINT, "--config", str(self.config), *map(str,args)],
                cwd=self.root, env=env, stdin=subprocess.PIPE if input_bytes is not None else subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                shell=False, creationflags=subprocess.CREATE_NO_WINDOW | 0x00000004)
            tracked = psutil.Process(process.pid)
            identity = {"pid": process.pid, "create_time": tracked.create_time()}
            save_new(self.logs / (stem + ".process.json"), encoded(identity))
            job.assign(process)
            for i, pipe, maximum in ((0,process.stdout,stdout_limit),(1,process.stderr,stderr_limit)):
                reader = threading.Thread(target=capture,args=(pipe,i,maximum),daemon=True)
                readers.append(reader); reader.start()
            tracked.resume()
            if input_bytes is not None:
                writer = threading.Thread(target=feed, daemon=True)
                readers.append(writer); writer.start()
            deadline, grace, next_tick = time.monotonic()+timeout, None, time.monotonic()+.1
            while process.poll() is None:
                now = time.monotonic()
                cause = ("output_limit" if overflow.is_set() or capture_error.is_set() else
                         "cancelled" if cancel is not None and cancel.is_set() else
                         "timed_out" if now >= deadline else None)
                if cause and interrupted is None:
                    interrupted = cause
                    if interrupt is not None:
                        try: interrupt(cause)
                        except Exception as exc: error = type(exc).__name__ + ":" + str(exc)[:120]
                    grace = time.monotonic()+12
                    if interrupt is None: job.terminate()
                if interrupted is None and tick is not None and now >= next_tick:
                    tick(); next_tick=time.monotonic()+.5
                if grace is not None and time.monotonic() >= grace:
                    job.terminate(); break
                time.sleep(.05)
            if executable_sha()!=self.executable_sha: raise ValueError("DOCKER_EXECUTABLE_CHANGED_DURING_COMMAND")
            verify_anonymous_config(self.config_file)
        except Exception as exc:
            error = type(exc).__name__ + ":" + str(exc)[:160]
        finally:
            try:
                if process is not None:
                    if process.poll() is None:
                        if job is not None: job.terminate()
                        if process.poll() is None: process.terminate()
                    process.wait(timeout=5)
                for reader in readers: reader.join(timeout=3)
                helper_ended = (process is None or process.poll() is not None) and not any(t.is_alive() for t in readers)
                active = job.active() if job is not None else 0
                if not helper_ended or active != 0: self.unknown = True
            except Exception:
                self.unknown = True; helper_ended = False; active = None
            if job is not None:
                try: job.close()
                except Exception: self.unknown = True
            if process is not None and helper_ended:
                try:
                    for pipe in (process.stdout, process.stderr): pipe.close()
                    process._handle.Close()
                except Exception: self.unknown = True
        value = {**intent, "process": identity, "finished_at": timestamp(),
                 "exit_code": process.returncode if process is not None else None,
                 "helper_exit_confirmed": helper_ended and active == 0 and not self.unknown, "job_active_processes": active,
                 "capture_complete": all(complete) and input_complete[0], "output_truncated": overflow.is_set(),
                 "interrupted": interrupted, "error": error,
                 "stdout": {"path": paths[0].name,"sha256":digest(bytes(buffers[0])),"bytes":len(buffers[0])},
                 "stderr": {"path": paths[1].name,"sha256":digest(bytes(buffers[1])),"bytes":len(buffers[1])}}
        save_new(self.logs/(stem+".json"),encoded(value)); self.index.append(value)
        return {**value,"out":bytes(buffers[0]),"err":bytes(buffers[1])}

    # 退出0还不够，helper／Job、采集完整性、截断及中断均须符合才返回成功。
    @staticmethod
    def require(value):
        if (value["exit_code"] != 0 or not value["helper_exit_confirmed"] or not value["capture_complete"]
                or value["job_active_processes"] != 0 or value["output_truncated"] or value["error"] or value["interrupted"]):
            raise DockerCommandError(value)
        return value
