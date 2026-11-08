# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Engineering doubles around ACTUAL component output, not production task credit."""
import copy,json,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock,patch
from product_console.security import contracts as c
from product_console.security.native_adapter import NativeAdapter
from product_console.security.project_analysis import ProjectAnalysisViews
from product_console.store import StoreError

class Views(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root=Path(__file__).resolve().parents[2]
        cls.home=cls.root/'runtime/d112/project-planning-20261103-v1/component-01'
        cls.job=json.loads((cls.home/'job/job.json').read_bytes())
        cls.wire=(cls.home/'stdout.json').read_bytes()
        cls.inventory=json.loads((cls.home/'job/inventory.json').read_bytes())['files']
    def setUp(self):
        j=self.job
        spec={k:j[k]for k in ('composition_sha256','rule_pack_sha256','model_pack_sha256','selected_rules','project_id')}
        spec.update(rule_pack='native-source/0.2.0-rc1',adapter_version='native-source-adapter/0.2.0-rc1',inputs=j['files'],
                    project_inventory=self.inventory,project_source_sha256=c.digest(c.encoded(self.inventory)),unsupported_file_count=1,excluded_count=0,gaps=[])
        snapshot={'id':j['snapshot_id'],'project_id':j['project_id'],'source_sha256':spec['project_source_sha256'],'selection_sha256':'a'*64,'upload_id':'unit-double-only'}
        self.request={'schema':'security-native-task-request/v1','id':j['task_id'],'workspace':j['workspace'],'snapshot':snapshot,'specification':spec,'plan_sha256':'b'*64}
        normalized=NativeAdapter().parse({'stdout':self.wire,'request':self.request,'reader':lambda e:(self.home/'job/source'/e['path']).read_bytes()})
        self.bodies={'request.json':c.encoded(self.request),'result.json':c.encoded(normalized),'stdout.json':self.wire}
        self.state={'id':j['task_id'],'index_state':'committed','status':'completed','observed_status':'completed','exit_confirmed':True,'cancel_requested':False,'result':{'count':1},
                    'artifacts':{n:{'bytes':len(v),'sha256':c.digest(v)}for n,v in self.bodies.items()}}
        self.manager=SimpleNamespace(root=self.root,store=SimpleNamespace(workspace=j['workspace']),indexed=lambda tid:self.request,
                    detail=lambda tid:self.state,download=lambda tid,n:self.bodies[n])
        self.projects=SimpleNamespace(detail=lambda *a,**k:{'snapshot':snapshot})
        self.service=ProjectAnalysisViews(self.manager,self.projects)
        self.folder=patch('product_console.security.project_analysis.records.folder',return_value=self.home);self.folder.start();self.addCleanup(self.folder.stop)
    def load(self):return self.service.load(self.job['snapshot_id'],self.job['task_id'])
    def test_actual_output_replayed_through_adapter_and_view(self):self.assertEqual(self.load()[0]['task_id'],self.job['task_id'])
    def test_new_normalized_pointer_is_nested(self):
        result=json.loads(self.bodies['result.json']);self.assertTrue(all(r['raw_ref']['pointer'].startswith('/rule_result/observations/')for r in result['observations']))
    def test_foreign_workspace_denied(self):
        self.manager.store.workspace='foreign'
        with self.assertRaises(StoreError):self.load()
    def test_foreign_snapshot_denied(self):
        with self.assertRaises(StoreError):self.service.load('foreign',self.job['task_id'])
    def test_uncommitted_not_published(self):
        self.state['index_state']='not_committed'
        with self.assertRaises(StoreError):self.load()
    def test_cancelled_not_normal_map(self):
        self.state.update(status='cancelled',observed_status='cancelled',cancel_requested=True,result=None)
        with self.assertRaises(StoreError):self.load()
    def test_unknown_exit_not_normal_map(self):
        self.state['exit_confirmed']=False
        with self.assertRaises(StoreError):self.load()
    def test_failed_not_empty_safe_map(self):
        self.state['status']='failed'
        with self.assertRaises(StoreError):self.load()
    def test_legacy_not_invented_map(self):
        self.request['specification']['rule_pack']='native-source/0.1.3-rc3'
        with self.assertRaises(StoreError):self.load()
    def test_changed_request_artifact_rejected(self):
        self.bodies['request.json']=b'{}'
        with self.assertRaises((ValueError,StoreError)):self.load()
    def test_changed_normalized_result_rejected(self):
        self.bodies['result.json']=b'{}'
        with self.assertRaises((ValueError,StoreError)):self.load()
    def test_page_binds_selected_history(self):
        page=self.service.section(self.job['snapshot_id'],self.job['task_id'],'calls','0')
        self.assertEqual(page['summary']['task_id'],self.job['task_id']);self.assertLessEqual(len(page['items']),50);self.assertGreater(page['total'],50)
    def test_negative_page(self):
        with self.assertRaises(StoreError):self.service.section('s','t','calls','-1')
    def test_unknown_section(self):
        with self.assertRaises(StoreError):self.service.section('s','t','execute','0')
    def test_foreign_source_ref(self):
        with self.assertRaises(StoreError):self.service.source(self.job['snapshot_id'],self.job['task_id'],'foreign.ref')
    def test_no_exact_span_no_fabricated_location(self):
        a=self.load()[0];row=next(r for r in a['functions']if r['span']is None)
        with self.assertRaises(StoreError):self.service.source(self.job['snapshot_id'],self.job['task_id'],row['id'])
    def test_source_is_bound_actual_bytes(self):
        a=self.load()[0];row=next(r for r in a['calls']if r['span'])
        source=self.service.source(self.job['snapshot_id'],self.job['task_id'],row['id'])
        self.assertEqual(source['source']['span'],row['span']);self.assertTrue(source['source']['untrusted_source'])
    def test_download_never_dispatches(self):
        a=json.loads(self.service.download(self.job['snapshot_id'],self.job['task_id']))
        self.assertFalse(a['dispatch_allowed']);self.assertEqual(a['model_calls'],0)
    def route(self,command,path,query=None):
        from product_console.security.routes import security_routes
        handler=Mock();handler.command=command
        with patch('product_console.security.routes.manager_for',return_value=self.manager),patch('product_console.security.routes.SecurityProjects',return_value=self.projects):
            security_routes(handler,'/api/security/v1/projects/'+self.job['snapshot_id']+'/analysis'+path,query or{},None)
        return handler
    def test_readonly_page_route(self):self.route('GET','/'+self.job['task_id']+'/plans/0').send_json.assert_called_once()
    def test_readonly_export_route(self):self.route('GET','/'+self.job['task_id']+'/download').send_bytes.assert_called_once()
    def test_POST_is_not_execution(self):
        with self.assertRaises(StoreError):self.route('POST','')
    def test_query_not_dispatch_channel(self):
        with self.assertRaises(StoreError):self.route('GET','',{'run':['true']})
