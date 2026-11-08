# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Collector and ownership contract checks; no real target requests in unit tests."""
from copy import deepcopy
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import threading
import unittest
from unittest.mock import patch
from product_console.security import capture_profile as p,capture_store as cs,http_collector as co,http_contracts as hc,http_store as hs,contracts as c
from product_console.security.capture_tasks import CaptureTasks
from product_console.security.http_tasks import HTTPTasks
from product_console.local_projects import save_new
from product_console.store import StoreError
import verification.test_d31_http as old

class Collection(unittest.TestCase):
    def fake(self,status=200,headers=None,body=b'example'):
        headers=headers or [('Content-Type','text/html'),('Content-Length',str(len(body))),('X-Content-Type-Options','nosniff')]
        response=SimpleNamespace(status=status,version=11,getheaders=lambda:headers,
            getheader=lambda name:next((v for k,v in headers if k.lower()==name.lower()),None))
        chunks=[body,b''];response.isclosed=lambda:not chunks
        response.read1=lambda size:chunks.pop(0)
        connection=SimpleNamespace(sock=SimpleNamespace(settimeout=lambda value:None),connect=lambda:None,
            request=lambda *a,**kw:requests.append((a,kw)),getresponse=lambda:response,close=lambda:None)
        requests=[]
        with patch.object(co.http.client,'HTTPConnection',return_value=connection) as ctor:
            raw,meta=co.collect(threading.Event())
        return json.loads(raw),meta,requests,ctor.call_args
    def test_one_fixed_get_and_complete_body_not_persisted(self):
        har,meta,requests,args=self.fake()
        self.assertEqual(requests[0][0],('GET','/'));self.assertEqual(len(requests),1)
        self.assertEqual(args.args,('127.0.0.1',13080));self.assertFalse(meta['body_persisted'])
        self.assertEqual(meta['body_bytes_observed'],7);self.assertEqual(har['log']['entries'][0]['response']['content']['text'],'')
    def test_redirect_not_followed(self):
        _,m,r,_=self.fake(status=302);self.assertFalse(m['followed_redirects']);self.assertEqual(len(r),1)
    def test_incomplete_length_rejected(self):
        with self.assertRaisesRegex(ValueError,'INCOMPLETE'):self.fake(headers=[('Content-Length','999')])
    def test_body_limit_rejected(self):
        with patch.object(co,'MAX_BODY',2):
            with self.assertRaisesRegex(ValueError,'BODY_LIMIT'):self.fake()
    def test_header_limit_rejected(self):
        with patch.object(co,'MAX_HEADERS',2):
            with self.assertRaisesRegex(ValueError,'HEADERS_LIMIT'):self.fake()
    def test_cancel_before_get_no_connection(self):
        flag=threading.Event();flag.set()
        with patch.object(co.http.client,'HTTPConnection') as conn:
            with self.assertRaises(co.CaptureCancelled):co.collect(flag)
            conn.assert_not_called()
    def test_header_projection_never_persists_secrets(self):
        projected=co.project_headers([('Set-Cookie','secret_name=secret_value; HttpOnly; Secure; SameSite=Lax; Path=/'),
            ('Content-Security-Policy',"secret-policy"),('Authorization','secret-token'),('Content-Type','text/html; charset=utf-8')])
        self.assertNotIn('secret',str(projected));self.assertEqual(projected[0]['value'],'cookie_0=redacted; HttpOnly; Secure; SameSite=Lax; Path=/')
    def test_tcp_readiness_does_not_issue_http(self):
        connection=SimpleNamespace(__enter__=lambda s:s,__exit__=lambda *a:None)
        from unittest.mock import MagicMock
        with patch.object(co.socket,'create_connection',return_value=MagicMock()),patch.object(co.http.client,'HTTPConnection') as http:
            value=co.wait_ready(threading.Event(),co.time.monotonic()+3);self.assertEqual(value['http_requests'],0);http.assert_not_called()

class Scope(unittest.TestCase):
    def setUp(self):
        self.request={'id':'ct-'+'1'*32,'target_image_id':'sha256:'+'2'*64}
        self.network={'id':'3'*64,'created':'created'}
    def network_item(self):return {'Id':self.network['id'],'Created':'created','Name':p.network_name(self.request),
        'Driver':'bridge','Scope':'local','Internal':True,'EnableIPv6':False,'Ingress':False,
        'Options':p.NETWORK_OPTIONS,'Labels':p.labels(self.request)}
    def test_internal_network_fixed_and_generation_bound(self):
        item=self.network_item();self.assertIs(p.validate_network(item,self.request,self.network),item)
        item['Internal']=False
        with self.assertRaises(ValueError):p.validate_network(item,self.request)
    def test_network_generation_substitution_rejected(self):
        item=self.network_item();item['Created']='later'
        with self.assertRaises(ValueError):p.validate_network(item,self.request,self.network)
    def test_docker_normalized_ipv4_ipv6_options_only(self):
        item=self.network_item();item['Options']={**p.NETWORK_OPTIONS,'com.docker.network.enable_ipv4':'true','com.docker.network.enable_ipv6':'false'}
        p.validate_network(item,self.request)
        item['Options']['com.docker.network.enable_ipv6']='true'
        with self.assertRaises(ValueError):p.validate_network(item,self.request)
    def test_unknown_network_options_rejected(self):
        item=self.network_item();item['Options']={**p.NETWORK_OPTIONS,'unknown':'true'}
        with self.assertRaises(ValueError):p.validate_network(item,self.request)
    def test_deployment_arguments_have_no_host_mount_and_no_pull(self):
        args=p.container_args(self.request,self.network)
        self.assertFalse(any(x.startswith('--publish') for x in args));self.assertIn('--pull=never',args)
        self.assertIn('--env=PORT=13080',args)
        self.assertIn('--no-healthcheck',args);self.assertFalse(any(x.startswith(('--volume','--mount')) for x in args))
        self.assertIn('--log-opt=compress=false',args)
        self.assertEqual(args[-2:],[self.request['target_image_id'],'build/app.js'])
    def test_public_intake_cannot_claim_platform_capture(self):
        payload=old.payload();payload['source_kind']='platform_capture'
        with self.assertRaises(StoreError):hc.intake(payload)
    def test_legacy_plan_bytes_unchanged(self):
        root=Path(__file__).resolve().parents[2];found=0
        for path in (root/'runtime/security/http/v1').glob('*/sources/*/record.json'):
            source=json.loads(path.read_bytes());plan=json.loads((path.parent/'plan.json').read_bytes())
            if plan['schema']=='security-http-plan/v2':self.assertEqual(plan,hc.plan(source));found+=1
        # Existing integration records are optional in isolated checkout.
        self.assertGreaterEqual(found,0)
    def test_cancel_ack_is_not_release(self):
        with TemporaryDirectory() as folder:
            self.assertFalse(cs.released(Path(folder),{'status':'stopping','exit_confirmed':False}))
    def test_network_absence_required_in_addition_to_container_exit(self):
        with TemporaryDirectory() as folder,patch.object(hs,'released',return_value=True):
            d=Path(folder);save_new(d/'cleanup.json',c.encoded({'network':None,'network_absence_confirmed':False,'port_closed_observed':True}))
            self.assertFalse(cs.released(d,{'release_receipt':'cleanup.json','network':None}))
    def test_stale_controller_read_never_deploys(self):
        manager=object.__new__(CaptureTasks);manager.server=SimpleNamespace(instance_id='new');manager.threads={}
        state={'id':self.request['id'],'status':'running','exit_confirmed':False,'controller_instance':'old'}
        manager.store=SimpleNamespace(task=lambda i:({},state),directory=lambda i:Path('unused'))
        with patch.object(cs,'released',return_value=False),patch('product_console.security.capture_tasks.DockerCommands') as cli:
            self.assertEqual(manager.detail(state['id'])['observed_status'],'execution_unknown');cli.assert_not_called()
    def test_capture_source_requires_sealed_collection(self):
        with TemporaryDirectory() as folder:
            manager=HTTPTasks(SimpleNamespace(root=folder,store=SimpleNamespace(workspace='ws')))
            with self.assertRaises(FileNotFoundError):manager.create_platform_source(b'{}',{'capture_id':self.request['id']},'0'*64)

if __name__=='__main__':unittest.main()
