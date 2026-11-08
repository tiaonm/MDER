# 固定本地普通GET的采集实现，与只分析已有材料的入口分开；这里只维护现有实现注释。
"""One fixed ordinary GET. No replay, redirects, assets, authentication or arbitrary URL."""
from datetime import datetime,timezone
import hashlib
import http.client
import re
import socket
import time
from workspace_layout import working_path
from . import contracts as c
from .capture_profile import MAX_BODY,MAX_HEADERS
from .http_versions import ORIGIN


class CaptureCancelled(ValueError):pass


# 仅尝试绑定固定环回端口，不扫描端口或网段。
def port_free():
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as sock:
        try:sock.bind(('127.0.0.1',13080));return True
        except OSError:return False


# 有界TCP就绪等待不计HTTP请求；应用观察和端口可连仍是不同前置。
def wait_ready(cancel,deadline,observe=None):
    attempts=0;application_ready=observe is None
    while time.monotonic()<deadline and attempts<240:
        if cancel.is_set():raise CaptureCancelled('CAPTURE_CANCELLED')
        attempts+=1
        if observe is not None and attempts%4==1:application_ready=observe() is not False
        if not application_ready:cancel.wait(.5);continue
        try:
            with socket.create_connection(('127.0.0.1',13080),timeout=.25):
                return {'tcp_attempts':attempts,'http_requests':0,'port':13080}
        except OSError:cancel.wait(.5)
    raise ValueError('CAPTURE_STARTUP_TIMEOUT')


# 原值只转白名单投影，Cookie用顺序别名且只留约定属性，CSP只留存在性。
def project_headers(headers):
    out=[];cookie=0
    for name,value in headers:
        name=name.lower();value=value.strip()
        if name=='content-type':
            mime=value.split(';')[0].lower();out.append({'name':name,'value':mime if mime in {'text/html','application/json','text/plain','application/octet-stream'} else 'application/octet-stream'})
        elif name=='x-content-type-options':out.append({'name':name,'value':'nosniff' if value.lower()=='nosniff' else '[redacted-present]'})
        elif name=='content-security-policy':out.append({'name':name,'value':'[redacted-present]' if value else ''})
        elif name=='set-cookie':
            attributes=[x.strip() for x in value.split(';')[1:]];alias='cookie_'+str(cookie)+'=redacted';cookie+=1
            for token in ('HttpOnly','Secure'):
                if any(x.lower()==token.lower() for x in attributes):alias+='; '+token
            same=next((x for x in attributes if re.fullmatch('samesite=(strict|lax|none)',x,re.I)),None)
            if same:alias+='; SameSite='+same.split('=')[1].capitalize()
            if any(x.lower()=='path=/' for x in attributes):alias+='; Path=/'
            out.append({'name':name,'value':alias})
    return out


# 一条固定GET且不跟重定向／加载资源；限量读正文并记摘要，公开HAR省略正文及凭据原值。
def collect(cancel):
    if cancel.is_set():raise CaptureCancelled('CAPTURE_CANCELLED_BEFORE_GET')
    start=datetime.now(timezone.utc).isoformat();deadline=time.monotonic()+15
    conn=http.client.HTTPConnection('127.0.0.1',13080,timeout=2)
    try:
        conn.connect();sock=conn.sock
        conn.request('GET','/',headers={'Accept':'text/html','Accept-Encoding':'identity','Connection':'close'})
        response=conn.getresponse();headers=response.getheaders()
        if len(c.encoded(headers))>MAX_HEADERS:raise ValueError('CAPTURE_HEADERS_LIMIT')
        hasher=hashlib.sha256();size=0
        while not response.isclosed():
            if cancel.is_set():raise CaptureCancelled('CAPTURE_CANCELLED_DURING_RESPONSE')
            remaining=deadline-time.monotonic()
            if remaining<=0:raise ValueError('CAPTURE_RESPONSE_DEADLINE')
            sock.settimeout(min(2,remaining));chunk=response.read1(min(65536,MAX_BODY-size+1))
            if not chunk:break
            size+=len(chunk)
            if size>MAX_BODY:raise ValueError('CAPTURE_RESPONSE_BODY_LIMIT')
            hasher.update(chunk)
        length=response.getheader('Content-Length')
        if length is not None and (not length.isdecimal() or int(length)!=size):raise ValueError('CAPTURE_RESPONSE_INCOMPLETE')
        projected=project_headers(headers);mime=next((h['value'] for h in projected if h['name']=='content-type'),'application/octet-stream')
        har={'log':{'version':'1.2','creator':{'name':'platform-header-projection','version':'1'},'entries':[
            {'startedDateTime':start,'time':0,'cache':{},'timings':{'send':0,'wait':0,'receive':0},
             'request':{'method':'GET','url':ORIGIN+'/','httpVersion':'HTTP/1.1','headers':[],
                        'queryString':[],'cookies':[],'headersSize':-1,'bodySize':0},
             'response':{'status':response.status,'statusText':'','httpVersion':'HTTP/1.1','headers':projected,'cookies':[],
                         'content':{'size':0,'mimeType':mime,'text':''},'redirectURL':'','headersSize':-1,'bodySize':0}}]}}
        raw=c.encoded(har)
        from .http_contracts import load_har
        load_har(raw)
        return raw,{'schema':'security-http-collection/v1','collector_version':'1.0.0',
            'captured_at':start,'completed_at':datetime.now(timezone.utc).isoformat(),
            'request':{'method':'GET','url':ORIGIN+'/','credentials':False,'query':False,'body':False},
            'http_get_attempts':1,'response_completed':True,'followed_redirects':False,'assets_loaded':False,
            'status':response.status,'http_version_observed':response.version,'projection_http_version':'HTTP/1.1',
            'response_header_count':len(headers),'projected_header_count':len(projected),
            'parsed_header_block_sha256':c.digest(c.encoded(headers)),
            'body_bytes_observed':size,'body_sha256':hasher.hexdigest(),'original_values_persisted':False,
            'body_persisted':False,'projection_sha256':c.digest(raw),
            'scope':'唯一GET /的脱敏响应头投影；原值只在内存读取，只有摘要，不是完整响应原件'}
    finally:conn.close()


# 使用既定目标容器命名空间的固定采集脚本，核返回范围、完成与摘要；失败不降级成宿主访问。
def collect_managed(cli,cid,cancel,root):
    """v2 transport; never falls back to a weaker host/network configuration."""
    from pathlib import Path
    from .adapters.osv import strict_json
    if cancel.is_set():raise CaptureCancelled('CAPTURE_CANCELLED_BEFORE_GET')
    script=working_path(root,'product_console/security/capture_worker.mjs').read_text('utf-8')
    execution=cli.command(['exec',cid,'node','--input-type=module','-e',script,'--','security-capture-fixed-get'],
        timeout=20,cancel=cancel,stdout_limit=128*1024,stderr_limit=16384)
    if cancel.is_set():raise CaptureCancelled('CAPTURE_CANCELLED_DURING_RESPONSE')
    value=strict_json(cli.require(execution)['out']);c.fields(value,{'headers','collection'})
    meta=value['collection'];headers=value['headers']
    if (meta['request']!={'method':'GET','url':ORIGIN+'/','credentials':False,'query':False,'body':False}
        or meta['http_get_attempts']!=1 or meta['response_completed'] is not True
        or meta['network_namespace']!='owned_target_container' or meta['host_port_published'] is not False
        or meta['followed_redirects'] is not False or meta['assets_loaded'] is not False
        or meta['body_persisted'] is not False or meta['original_values_persisted'] is not False
        or type(meta['body_bytes_observed']) is not int or not 0<=meta['body_bytes_observed']<=MAX_BODY):
        raise ValueError('CAPTURE_MANAGED_BINDING')
    c.sha(meta['body_sha256']);c.sha(meta['parsed_header_block_sha256'])
    mime=next((h['value'] for h in headers if h['name']=='content-type'),'application/octet-stream')
    har={'log':{'version':'1.2','creator':{'name':'platform-header-projection','version':'1'},'entries':[
        {'startedDateTime':meta['captured_at'],'time':0,'cache':{},'timings':{'send':0,'wait':0,'receive':0},
         'request':{'method':'GET','url':ORIGIN+'/','httpVersion':'HTTP/1.1','headers':[],'queryString':[],
                    'cookies':[],'headersSize':-1,'bodySize':0},
         'response':{'status':meta['status'],'statusText':'','httpVersion':'HTTP/1.1','headers':headers,'cookies':[],
                     'content':{'size':0,'mimeType':mime,'text':''},'redirectURL':'','headersSize':-1,'bodySize':0}}]}}
    raw=c.encoded(har)
    from .http_contracts import load_har
    load_har(raw);meta['projection_sha256']=c.digest(raw);return raw,meta
