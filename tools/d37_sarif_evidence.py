"""Documented SARIF output diagnostic, exact approved 16 models and D36 bytes."""
import argparse, json, shutil, uuid
from pathlib import Path
from tools.run_d37_models import ROOT,read,save,pinned,require
from product_console.security import semgrep_container as container
from product_console.security.docker_cli import DockerCommands
from product_console.security.semgrep_tool import IMAGE,validate_image


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--format',choices=('sarif','text'),default='sarif');fmt=parser.parse_args().format
    pinned();f=Path((ROOT/'_work/d37_current.txt').read_text());d=f/(fmt+'-diagnostic');d.mkdir(exist_ok=False)
    old=read(f/'models/artifacts/request.json');request=json.loads(json.dumps(old));request['id']='st-'+uuid.uuid4().hex
    require(request['snapshot']['calibration']['dataset_id']=='python-sql-models-v1','ONLY_16_MODELS')
    require(len(request['specification']['inputs'])==16,'ONLY_16_FILES')
    source_root=ROOT/'runtime/security/v1/tasks'/old['id']
    # Locate through the task ledger's registered root, not a guessed project path.
    from product_console.security.task_records import folder
    source_root=folder(ROOT,old['id'])
    shutil.copytree(source_root/'source',d/'source');shutil.copytree(source_root/'rules',d/'rules')
    args=read(f/'models/artifacts/invocation.json')['engine_arguments']
    args=['--'+fmt if x=='--json' else x for x in args]
    save(d/'request.json',request);save(d/'scope.json',{'diagnostic':'documented '+fmt+' --dataflow-traces only; no engine modification/login',
        'parent_task':old['id'],'models':16,'four_or_28':False,'arguments':args})
    cli=DockerCommands(ROOT,d,expected_executable_sha=request['specification']['docker_sha256']);cid=None;created=False;released=False
    try:
        validate_image(cli.require(cli.command(['image','inspect',IMAGE]))['out'])
        argv=container.create_arguments(request,d,args);save(d/'invocation.json',{'arguments':argv})
        cid=cli.require(cli.command(argv))['out'].decode().strip();created=True
        item=container.inspect_container(cli,cid,request,d,args)
        save(d/'container.json',{'id':cid,'image':item['Image'],'labels':container.labels(request)})
        run=cli.command(['container','start','--attach',cid],timeout=300,stdout_limit=32*1024*1024)
        save(d/('stdout.sarif' if fmt=='sarif' else 'stdout.txt'),run['out']);save(d/'stderr.log',run['err'])
        current=container.inspect_container(cli,cid,request,d,args)
        require(current['State']['Running'] is False and run['exit_code']==0 and run['capture_complete'],'DIAGNOSTIC_COMPLETE')
        if fmt=='text':
            text=run['out'].decode('utf-8');save(d/'result.json',{'syntax_success':True,'text_received':True,'contains_trace_heading':any(x in text.lower() for x in ['taint comes from','taint flows through','dataflow trace'])})
            print(text[:14000]);return
        value=json.loads(run['out']);results=value['runs'][0]['results']
        save(d/'result.json',{'results':len(results),'with_code_flows':sum(bool(x.get('codeFlows')) for x in results),'syntax_success':True})
        print(json.dumps({'results':len(results),'with_code_flows':sum(bool(x.get('codeFlows')) for x in results),'example':results[0] if results else None},ensure_ascii=False)[:6000])
    finally:
        if created:
            current=container.inspect_container(cli,cid,request,d,args)
            if current['State'].get('Running'):cli.require(cli.command(['container','stop','--time','5',cid],timeout=15))
            current=container.inspect_container(cli,cid,request,d,args)
            require(current['State'].get('Running') is False,'DIAGNOSTIC_EXIT')
            cli.require(cli.command(['container','rm',cid]));released=container.absent(cli,cid) and not cli.unknown
        save(d/'cleanup.json',{'container_id':cid,'created':created,'released':released,'unknown_helper':cli.unknown})
        require(not created or released,'DIAGNOSTIC_RELEASE')


if __name__=='__main__':main()
