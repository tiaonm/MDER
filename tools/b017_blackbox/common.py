"""Bounded primitives for the separately frozen B-017 local experiment."""
from pathlib import Path
from datetime import datetime, timezone
import hashlib
import json
import os
import sys
import threading
import signal

HERE = Path(__file__).resolve().parent
VERSION = '0.1.0rc1'
PROFILE = 'b017-desktop-sqli-v1'
DOCKER = r'D:\Docker\Desktop\resources\bin\docker.exe'
STOP = threading.Event()

def now():
    return datetime.now(timezone.utc).isoformat()

def need(value, code):
    if not value:
        raise RuntimeError(code)

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2, allow_nan=False) + '\n').encode('utf-8')

def read(path):
    from evaluate import strict_json
    return strict_json(Path(path).read_bytes())

def write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as handle:
        handle.write(value if isinstance(value, bytes) else encoded(value))
        handle.flush()
        os.fsync(handle.fileno())

def descriptor(name, raw):
    return {'path': name, 'size_bytes': len(raw), 'sha256': sha(raw)}

def filemap(root):
    root = Path(root)
    return {p.relative_to(root).as_posix(): sha(p.read_bytes()) for p in sorted(root.rglob('*')) if p.is_file()}

def verify(baseline):
    data = read(baseline)
    need(data['version'] == VERSION and data['profile_id'] == PROFILE, 'wrong_frozen_version')
    need(filemap(HERE) == data['files'], 'frozen_file_set_changed')
    need(sha(Path(sys.executable).read_bytes()) == data['runtime']['executable_sha256'], 'runtime_changed')
    return data

def install_stop():
    def latch(_number, _frame):
        STOP.set()
    signal.signal(signal.SIGTERM, latch)
    signal.signal(signal.SIGINT, latch)

class Journal:
    def __init__(self, path, analysis_id):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.handle = self.path.open('xb')
        self.sequence = 0
        self.analysis_id = analysis_id
    def add(self, event, detail='', container_id=None, network_id=None):
        self.sequence += 1
        row = {'schema': 'b017-event/v1', 'analysis_id': self.analysis_id, 'sequence': self.sequence,
               'at': now(), 'event': event, 'detail': detail, 'container_id': container_id, 'network_id': network_id}
        self.handle.write(json.dumps(row, ensure_ascii=False, sort_keys=True).encode() + b'\n')
        self.handle.flush()
        os.fsync(self.handle.fileno())
    def close(self):
        self.handle.close()
