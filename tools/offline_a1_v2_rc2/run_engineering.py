"""Explicitly confirmed, engine-free 32+20-case runner. Not run during D51."""
from pathlib import Path
import argparse,io,time,unittest,uuid,traceback,socket,subprocess,sys
from unittest.mock import patch
import xml.etree.ElementTree as ET
from .common import require,save_new,encoded
from .artifacts import ROOT,load_binding,reference
from .case_catalog import ORIGINAL_IDS,FRAMING_IDS,IDS,SUITE,GROUPS

class Recorded(unittest.TextTestResult):
    def startTest(self,test):
        super().startTest(test);self.rows=getattr(self,'rows',[]);self.current={'name':test._testMethodName,'class':type(test).__name__,'group':'original_contract32' if type(test).__name__=='Engineering32' else 'strict_framing20','started':time.monotonic(),'status':'unknown'}
    def stopTest(self,test):
        self.current['seconds']=time.monotonic()-self.current.pop('started');self.rows.append(self.current);super().stopTest(test)
    def addSuccess(self,test):self.current['status']='passed';super().addSuccess(test)
    def addFailure(self,test,err):self.current.update(status='failure',detail=self._exc_info_to_string(err,test));super().addFailure(test,err)
    def addError(self,test,err):self.current.update(status='error',detail=self._exc_info_to_string(err,test));super().addError(test,err)
    def addSkip(self,test,reason):self.current.update(status='skipped',detail=reason);super().addSkip(test,reason)
    def addSubTest(self,test,subtest,err):
        if err is not None:
            status='failure' if issubclass(err[0],test.failureException) else 'error'
            self.current.update(status=status,detail=self.current.get('detail','')+self._exc_info_to_string(err,subtest))
        super().addSubTest(test,subtest,err)

def execute(binding_sha):
    load_binding(binding_sha)
    home=ROOT/'runtime/offline-a1/0.2.0-rc2';run_id='engineering-'+uuid.uuid4().hex
    save_new(home/'engineering-intent.json',{'schema':'offline-a1-engineering-intent/v2','run_id':run_id,'binding_sha256':binding_sha,'cases':52,'groups':GROUPS,'engine_calls_allowed':0})
    d=home/'engineering'/run_id;d.mkdir(parents=True,exist_ok=False);stream=io.StringIO()
    from .test_engineering import Engineering32
    from .test_framing import Framing20
    require(sorted(x for x in dir(Engineering32) if x.startswith('test_'))==sorted('test_'+i for i in ORIGINAL_IDS),'EXACT_32_METHODS')
    require(sorted(x for x in dir(Framing20) if x.startswith('test_'))==sorted('test_'+i for i in FRAMING_IDS),'EXACT_20_METHODS')
    suite=unittest.TestSuite([Engineering32('test_'+i) for i in ORIGINAL_IDS]+[Framing20('test_'+i) for i in FRAMING_IDS])
    # Even a mistaken engineering case cannot start a real tool or network.
    with patch.object(subprocess,'Popen',side_effect=AssertionError('ENGINE_OR_SERVICE_FORBIDDEN')),patch.object(socket,'socket',side_effect=AssertionError('NETWORK_FORBIDDEN')):
        result=unittest.TextTestRunner(stream=stream,verbosity=2,resultclass=Recorded).run(suite)
    rows=getattr(result,'rows',[]);xml=ET.Element('testsuite',name='offline-a1-rc2-engineering52',tests=str(result.testsRun),failures=str(len(result.failures)),errors=str(len(result.errors)),skipped=str(len(result.skipped)))
    for row in rows:
        case=ET.SubElement(xml,'testcase',classname='offline_a1_v2_rc2.'+row['class'],name=row['name'],time=str(row['seconds']),group=row['group'])
        if row['status']!='passed':ET.SubElement(case,row['status'] if row['status']!='skipped' else 'skipped').text=row.get('detail','')
    save_new(d/'stdout.log',stream.getvalue().encode());save_new(d/'cases.json',rows);save_new(d/'junit.xml',ET.tostring(xml,encoding='utf-8',xml_declaration=True))
    actual=[x['name'].removeprefix('test_') for x in rows]
    group_results={name:{'tests':sum(x['group']==name for x in rows),'passed':sum(x['group']==name and x['status']=='passed' for x in rows),'case_ids':[x['name'].removeprefix('test_') for x in rows if x['group']==name]} for name in GROUPS}
    summary={'schema':'offline-a1-engineering-result/v2','suite':SUITE,'run_id':run_id,'binding_sha256':binding_sha,
        'tests':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped),'case_ids':actual,
        'passed':result.wasSuccessful() and actual==IDS and result.testsRun==52 and not result.skipped,
        'groups':group_results,'engine_calls':0,'engineering_only_not_new_native_evidence':True,'includes_historical_raw_replay':True,'artifacts':[reference(d/n) for n in ('stdout.log','cases.json','junit.xml')]}
    save_new(d/'result.json',summary);print(encoded(summary).decode());return 0 if summary['passed'] else 2
def main():
    p=argparse.ArgumentParser();p.add_argument('--execute',action='store_true');p.add_argument('--confirm-binding-sha256');a=p.parse_args()
    if not a.execute:print('No execution. Engineering52 requires actual D51 binding confirmation.');return 0
    return execute(a.confirm_binding_sha256)
if __name__=='__main__':sys.exit(main())
