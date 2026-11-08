"""Local owned target/collector/probe; private stdin, closed stdout events."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import queue
import signal
import sqlite3
import sys
import threading
import time
from common import JsonJournal,scan_records,strict_object,stdout_event,utc_now,write_new

class Control:
    def __init__(self):
        self.messages=queue.Queue();self.stop=threading.Event();self.reason=None;self.received=None
        self.reader=threading.Thread(target=self._read,daemon=True);self.reader.start()
        for number in (signal.SIGTERM,signal.SIGINT):signal.signal(number,lambda n,f:self.latch(signal.Signals(n).name))
    def latch(self,reason):
        if not self.stop.is_set():self.reason=reason;self.received=utc_now();self.stop.set()
    def _read(self):
        try:
            pending=bytearray()
            while True:
                raw=os.read(sys.stdin.fileno(),65536)
                if not raw:self.latch('controller_eof');return
                pending.extend(raw)
                if len(pending)>16*1024*1024:raise ValueError('private_input_limit')
                if b'\n' not in pending:continue
                line,remainder=pending.split(b'\n',1)
                if remainder:raise ValueError('pipelined_input_not_allowed')
                value=strict_object(line);pending.clear()
                if value=={'operation':'stop'}:self.latch('stdin_stop')
                self.messages.put(value)
                if value in ({'operation':'stop'},{'operation':'finish'}):return
        except BaseException:self.latch('invalid_controller_input')
    def next(self,seconds=30):
        deadline=time.monotonic()+seconds
        while time.monotonic()<deadline:
            if self.stop.is_set():raise RuntimeError('controller_stop')
            try:return self.messages.get(timeout=min(.2,max(.001,deadline-time.monotonic())))
            except queue.Empty:pass
        raise TimeoutError('private_input_deadline')
    def record(self,journal):
        if self.reason:journal.append({'event':'control_stop_received','mechanism':self.reason,'received_at':self.received,'at':utc_now()})

def file_records(root):
    rows=[]
    for p in sorted(root.rglob('*')):
        if p.is_symlink():raise RuntimeError('linked_runtime_material')
        if p.is_file():rows.append({'path':p.relative_to(root).as_posix(),'base64':base64.b64encode(p.read_bytes()).decode()})
    return rows

