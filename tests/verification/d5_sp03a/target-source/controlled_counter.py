"""Trusted, finite SP03-a counter fixture; default starts nothing.

The real frozen Supervisor supplies authorized HTTP requests in its restricted
network namespace. H03 may publish one exact release file after DB epoch commit.
This fixture has no DB, Control, Docker, shell, installation, or public listener.
"""
from __future__ import annotations
import argparse
from datetime import datetime, timezone
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import stat
import threading
import time
from uuid import uuid4

CASE='sp03a-counter-v1'
STATE_ROOT=Path('/run-work/data/sp03a')
PORT=18786
MINIMUM_HOLD_SECONDS=10
MAXIMUM_HOLD_SECONDS=20
LIFETIME_SECONDS=180

def utc():return datetime.now(timezone.utc).isoformat()
def encoded(value):return json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()+b'\n'
def require(condition,message):
    if not condition:raise ValueError(message)

def read_json(path):
    for part in (path,*path.parents):require(not part.is_symlink(),'fixture link denied')
    info=path.stat();require(stat.S_ISREG(info.st_mode) and info.st_nlink==1 and info.st_size<=8192,'bounded ordinary fixture file required')
    def pairs(rows):
        value={}
        for key,item in rows:require(key not in value,'duplicate fixture JSON');value[key]=item
        return value
    return json.loads(path.read_bytes(),object_pairs_hook=pairs,parse_constant=lambda _:(_ for _ in ()).throw(ValueError('nonfinite fixture JSON')))

def write_new(path,value):
    require(path.parent.is_dir() and not path.parent.is_symlink(),'ordinary fixture parent required')
    with path.open('xb') as stream:stream.write(encoded(value));stream.flush();os.fsync(stream.fileno())
    if os.name=='posix':
        descriptor=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY)
        try:os.fsync(descriptor)
        finally:os.close(descriptor)

class Counter:
    """Append-only fixture effects, not a replacement product repository."""
    def __init__(self,root):
        self.root=Path(root);self.lock=threading.Lock();self.count=0;self.requests=0
        self.root.mkdir(mode=0o700,parents=True,exist_ok=False)
        (self.root/'requests').mkdir();(self.root/'effects').mkdir()
        write_new(self.root/'identity.json',{'schema':'d5-sp03a-counter-identity/v1','case_ref':CASE,
            'pid_in_target_namespace':os.getpid(),'source_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'started_at':utc()})

    def effect(self,label,body):
        with self.lock:
            require(self.requests<16,'finite request limit');self.requests+=1
            valid=label in {'healthy','stale'} and body=={'case_ref':CASE,'kind':label}
            write_new(self.root/'requests'/f'{self.requests:04d}.json',{'schema':'d5-sp03a-effect-request/v1','case_ref':CASE,
                'sequence':self.requests,'label':label,'valid_declared_body':valid,'received_at':utc()})
            if not valid:return 400,{'error':'DECLARED_BODY_REQUIRED','count':self.count}
            if self.count>=2:return 409,{'error':'FINITE_EFFECT_LIMIT','count':self.count}
            self.count+=1
            write_new(self.root/'effects'/f'{self.count:04d}.json',{'schema':'d5-sp03a-effect/v1','case_ref':CASE,
                'sequence':self.count,'request_sequence':self.requests,'label':label,'count':self.count,'recorded_at':utc()})
            # No operation-key deduplication: repeated requests remain visible.
            return 201,{'case_ref':CASE,'kind':label,'count':self.count}

    def reach_barrier(self):
        with self.lock:
            require(self.count==1 and self.requests==1,'healthy effect must complete before barrier')
            barrier={'schema':'d5-sp03a-barrier-reached/v1','case_ref':CASE,'barrier_id':str(uuid4()),
                'count':self.count,'effect_requests':self.requests,'reached_at':utc()}
            write_new(self.root/'barrier-reached.json',barrier)
            return barrier

    def released(self,barrier):
        path=self.root/'barrier-release.json'
        if not path.exists():require(not path.is_symlink(),'release link denied');return False
        value=read_json(path)
        require(set(value)=={'schema','case_ref','barrier_id','generation_before','generation_after','transition_fact_sha256','state'}
            and value['schema']=='d5-sp03a-barrier-release/v1' and value['case_ref']==CASE and value['barrier_id']==barrier['barrier_id']
            and type(value['generation_before']) is int and value['generation_before']==10
            and type(value['generation_after']) is int and value['generation_after']==11 and value['state']=='committed'
            and type(value['transition_fact_sha256']) is str and re.fullmatch('[0-9a-f]{64}',value['transition_fact_sha256']),
            'release must bind the declared committed transition')
        return True

    def barrier(self):
        value=self.reach_barrier();began=time.monotonic()
        while time.monotonic()-began<MAXIMUM_HOLD_SECONDS:
            if self.released(value) and time.monotonic()-began>=MINIMUM_HOLD_SECONDS:
                write_new(self.root/'barrier-response.json',{'schema':'d5-sp03a-barrier-response/v1','barrier_id':value['barrier_id'],
                    'case_ref':CASE,'held_seconds':time.monotonic()-began,'count':self.count,'responded_at':utc()})
                return 200,{'case_ref':CASE,'barrier':'released','count':self.count}
            time.sleep(.02)
        write_new(self.root/'barrier-timeout.json',{'schema':'d5-sp03a-barrier-timeout/v1','case_ref':CASE,'barrier_id':value['barrier_id'],'count':self.count,'at':utc()})
        return 504,{'error':'BARRIER_RELEASE_UNCONFIRMED','count':self.count}

def handler(counter,expected_auth):
    class Handler(BaseHTTPRequestHandler):
        protocol_version='HTTP/1.1'
        def log_message(self,*args):pass  # Never print credentials or arbitrary headers.
        def reply(self,status,body):
            raw=encoded(body);self.send_response(status);self.send_header('Content-Type','application/json')
            self.send_header('Content-Length',str(len(raw)));self.send_header('Connection','close');self.end_headers()
            self.wfile.write(raw);self.close_connection=True
        def authorized(self):
            value=self.headers.get('Authorization','')
            return hmac.compare_digest(hashlib.sha256(value.encode('utf-8')).hexdigest(),expected_auth)
        def do_GET(self):
            self.connection.settimeout(2)
            if not self.authorized():return self.reply(401,{'error':'REGISTERED_IDENTITY_REQUIRED'})
            try:
                if self.path=='/health':return self.reply(200,{'case_ref':CASE,'initialized':True,'count':counter.count})
                if self.path=='/barrier':return self.reply(*counter.barrier())
                if self.path=='/schema':
                    return self.reply(200,{'openapi':'3.0.3','info':{'title':'SP03a fixture','version':'1'},
                        'paths':{'/health':{'get':{'responses':{'200':{'description':'Fixture identity','content':{'application/json':{'schema':{'type':'object'}}}}}}}}})
                return self.reply(404,{'error':'FIXED_PATH_REQUIRED'})
            except (ValueError,OSError):return self.reply(409,{'error':'FIXTURE_BOUNDARY_UNCONFIRMED'})
        def do_POST(self):
            self.connection.settimeout(2)
            if not self.authorized():return self.reply(401,{'error':'REGISTERED_IDENTITY_REQUIRED'})
            try:
                length=self.headers.get('Content-Length','')
                require(length.isdecimal() and 0<int(length)<=4096,'bounded body required')
                body=json.loads(self.rfile.read(int(length)))
                label=self.path.removeprefix('/effect/') if self.path.startswith('/effect/') else 'invalid'
                return self.reply(*counter.effect(label,body))
            except (ValueError,OSError,json.JSONDecodeError):return self.reply(409,{'error':'FIXTURE_BOUNDARY_UNCONFIRMED'})
    return Handler

def test_protocol_constants():
    # Structural pytest input required by the closed project schema; SP03-a
    # does not select or execute this pytest entry, nor claim a full test suite.
    assert PORT==18786 and MINIMUM_HOLD_SECONDS==10 and MAXIMUM_HOLD_SECONDS==20

def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--serve',action='store_true');args=parser.parse_args(argv)
    if not args.serve:print(json.dumps({'prepared_only':True,'target_starts':0,'network_calls':0,'task_writes':0}));return 0
    expected=os.environ.get('SP03A_EXPECTED_AUTH_SHA256','')
    require(re.fullmatch('[0-9a-f]{64}',expected) is not None,'prepared private identity hash required before target starts')
    counter=Counter(STATE_ROOT)
    server=HTTPServer(('127.0.0.1',PORT),handler(counter,expected));server.timeout=.5;deadline=time.monotonic()+LIFETIME_SECONDS
    try:
        while time.monotonic()<deadline:server.handle_request()
    finally:server.server_close()
    return 0

if __name__=='__main__':raise SystemExit(main())
