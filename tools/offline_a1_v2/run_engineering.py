"""Explicitly confirmed, engine-free 32-case runner. Not run during D49."""
from pathlib import Path
import argparse,io,time,unittest,uuid,traceback,socket,subprocess,sys
from unittest.mock import patch
import xml.etree.ElementTree as ET
from .common import require,save_new,encoded
from .artifacts import ROOT,load_binding,reference

IDS=['P'+str(i).zfill(2) for i in range(1,9)]+['N'+str(i).zfill(2) for i in range(1,25)]
class Recorded(unittest.TextTestResult):
    def startTest(self,test):
        super().startTest(test);self.rows=getattr(self,'rows',[]);self.current={'name':test._testMethodName,'started':time.monotonic(),'status':'unknown'}
    def stopTest(self,test):
        self.current['seconds']=time.monotonic()-self.current.pop('started');self.rows.append(self.current);super().stopTest(test)
    def addSuccess(self,test):self.current['status']='passed';super().addSuccess(test)
    def addFailure(self,test,err):self.current.update(status='failure',detail=self._exc_info_to_string(err,test));super().addFailure(test,err)
    def addError(self,test,err):self.current.update(status='error',detail=self._exc_info_to_string(err,test));super().addError(test,err)
    def addSkip(self,test,reason):self.current.update(status='skipped',detail=reason);super().addSkip(test,reason)

def execute(binding_sha):
    load_binding(binding_sha)
    home=ROOT/'runtime/offline-a1/0.2.0-rc1';run_id='engineering-'+uuid.uuid4().hex
    save_new(home/'engineering-intent.json',{'schema':'offline-a1-engineering-intent/v2','run_id':run_id,'binding_sha256':binding_sha,'cases':32,'engine_calls_allowed':0})
    d=home/'engineering'/run_id;d.mkdir(parents=True,exist_ok=False);stream=io.StringIO()
    from .test_engineering import Engineering32
    require(sorted(x for x in dir(Engineering32) if x.startswith('test_'))==sorted('test_'+i for i in IDS),'EXACT_32_METHODS')
    suite=unittest.TestSuite(Engineering32('test_'+i) for i in IDS)
    # Even a mistaken engineering case cannot start a real tool or network.
    with patch.object(subprocess,'Popen',side_effect=AssertionError('ENGINE_OR_SERVICE_FORBIDDEN')),patch.object(socket,'socket',side_effect=AssertionError('NETWORK_FORBIDDEN')):
        result=unittest.TextTestRunner(stream=stream,verbosity=2,resultclass=Recorded).run(suite)
    rows=getattr(result,'rows',[]);xml=ET.Element('testsuite',name='offline-a1-v2-engineering32',tests=str(result.testsRun),failures=str(len(result.failures)),errors=str(len(result.errors)),skipped=str(len(result.skipped)))
    for row in rows:
        case=ET.SubElement(xml,'testcase',classname='offline_a1_v2.Engineering32',name=row['name'],time=str(row['seconds']))
        if row['status']!='passed':ET.SubElement(case,row['status'] if row['status']!='skipped' else 'skipped').text=row.get('detail','')
    save_new(d/'stdout.log',stream.getvalue().encode());save_new(d/'cases.json',rows);save_new(d/'junit.xml',ET.tostring(xml,encoding='utf-8',xml_declaration=True))
    actual=[x['name'].removeprefix('test_') for x in rows]
    summary={'schema':'offline-a1-engineering-result/v2','suite':'offline-a1-v2-engineering32/v1','run_id':run_id,'binding_sha256':binding_sha,
        'tests':result.testsRun,'failures':len(result.failures),'errors':len(result.errors),'skipped':len(result.skipped),'case_ids':actual,
        'passed':result.wasSuccessful() and actual==IDS and result.testsRun==32 and not result.skipped,
        'engine_calls':0,'synthetic_engineering_data_only':True,'artifacts':[reference(d/n) for n in ('stdout.log','cases.json','junit.xml')]}
    save_new(d/'result.json',summary);print(encoded(summary).decode());return 0 if summary['passed'] else 2
def main():
    p=argparse.ArgumentParser();p.add_argument('--execute',action='store_true');p.add_argument('--confirm-binding-sha256');a=p.parse_args()
    if not a.execute:print('No execution. Engineering32 requires actual D49 binding confirmation.');return 0
    return execute(a.confirm_binding_sha256)
if __name__=='__main__':sys.exit(main())
