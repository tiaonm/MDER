# 一个冻结配置修订的只读绑定与显式构建入口，不随读取自动改变目标。
"""One frozen local configuration revision; reads never build or launch."""
from pathlib import Path
from workspace_layout import workspace_root
import re,uuid
from ..local_projects import ordinary,read_json,save_new
from . import contracts as c
from .docker_cli import DockerCommands,DOCKER
from .osv_tool import file_sha
from .adapters.osv import strict_json

ID='juice-shop-20.3.0-csp-presence-r1'
ROOT_FILES=('rules/http-revisions/'+ID+'/manifest.json','rules/http-revisions/'+ID+'/server.js',
            'rules/http-revisions/'+ID+'/expectation.json')
PROOF_SCRIPT="const f=require('fs'),h=require('crypto');process.stdout.write(JSON.stringify({server_sha256:h.createHash('sha256').update(f.readFileSync('/app/build/server.js')).digest('hex'),manifest_sha256:h.createHash('sha256').update(f.readFileSync('/app/security-config-revision.json')).digest('hex')}))"

# 核修订版本、固定范围、server字节和预期对manifest的引用，拒绝用近似版本补齐。
def frozen(root):
    root=Path(root);raw=ordinary(root/ROOT_FILES[0]).read_bytes();value=strict_json(raw)
    if (value['schema']!='security-http-target-revision/v1' or value['id']!=ID
        or value['application_version']!='20.3.0' or value['node_version']!='22.23.4'
        or not re.fullmatch('sha256:[0-9a-f]{64}',value['base_image_id'])
        or value['scope']!={'method':'GET','url':'http://127.0.0.1:13080/','network_namespace':'owned_target_container','get_budget':1,'host_port_published':False}
        or file_sha(root/ROOT_FILES[1])!=value['server_sha256']):
        c.fail('HTTP_REVISION_CHANGED','冻结的配置修订与来源摘要不一致。',409)
    expected=read_json(root/ROOT_FILES[2])
    if expected['revision_id']!=ID or expected['revision_manifest_sha256']!=c.digest(raw):
        c.fail('HTTP_REVISION_EXPECTATION','配置修订与冻结预期不一致。',409)
    return value,c.digest(raw),expected,file_sha(root/ROOT_FILES[2])

def receipt(root):return ordinary(Path(root)/'tools/security-engines/http-target-revisions'/frozen(root)[1]/'prepared.json')

# 当前准备回执须绑定CLI和修订，ready不表示目标已启动或配置效果已验证。
def inspect(root):
    value,sha,expectation,expected_sha=frozen(root)
    result={'id':ID,'manifest':value,'manifest_sha256':sha,'expectation':expectation,'expectation_sha256':expected_sha,
            'ready':False,'receipt_sha256':None,'image_id':None}
    try:
        path=receipt(root)
        if path.stat().st_size>128*1024:return result
        raw=path.read_bytes();prepared=strict_json(raw)
        if (prepared['schema']!='security-http-revision-prepared/v1' or prepared['revision_id']!=ID
            or prepared['manifest_sha256']!=sha or prepared['server_sha256']!=value['server_sha256']
            or prepared['base_image_id']!=value['base_image_id'] or prepared['docker_sha256']!=file_sha(DOCKER)
            or prepared['target_started'] is not False or not re.fullmatch('sha256:[0-9a-f]{64}',prepared['image_id'])):return result
        result.update(ready=True,receipt_sha256=c.digest(raw),image_id=prepared['image_id'])
    except (OSError,KeyError,ValueError,TypeError):pass
    return result

# 只从已准备的确切修订投影执行引用，不接受任意请求镜像。
def binding(ready):
    if not ready['ready']:c.fail('HTTP_REVISION_NOT_READY','冻结修订镜像尚未准备，不自动构建或替换。',409)
    m=ready['manifest']
    return {'id':ID,'version_label':m['version_label'],'manifest_sha256':ready['manifest_sha256'],
        'server_sha256':m['server_sha256'],'base_image_id':m['base_image_id'],
        'image_id':ready['image_id'],'receipt_sha256':ready['receipt_sha256']}

# 实际配置探针输出必须与原server／manifest摘要精确相等，不仅检查字段存在。
def verify_proof(value,revision):
    if value!={'server_sha256':revision['server_sha256'],'manifest_sha256':revision['manifest_sha256']}:
        c.fail('HTTP_REVISION_RUNTIME','实际安装配置字节与冻结修订不一致。',409)
    return value

# 显式准备仅从固定基镜像复制已冻结修订，构建后核IID／标签及原配置未变；旧回执冲突保留。
def prepare(root):
    root=Path(root);ready=inspect(root)
    if ready['ready']:return ready
    if receipt(root).exists():c.fail('HTTP_REVISION_RECEIPT','已有不同准备回执；旧原件保留。',409)
    m,sha,_,_=frozen(root);directory=ordinary(root/'runtime/d34/preparation'/uuid.uuid4().hex)
    directory.mkdir(parents=True,exist_ok=False);cli=DockerCommands(root,directory)
    image=strict_json(cli.require(cli.command(['image','inspect',m['base_image_id']],timeout=10))['out'])[0]
    cfg=image.get('Config') or {}
    if (image.get('Id')!=m['base_image_id'] or image.get('Architecture')!='amd64' or image.get('Os')!='linux'
        or cfg.get('User')!='65532:65532' or cfg.get('WorkingDir')!='/app'
        or cfg.get('Entrypoint')!=['node','build/app.js'] or cfg.get('Volumes')):raise ValueError('REVISION_BASE_IMAGE_IDENTITY')
    save_new(directory/'base-image.json',c.encoded(image));context=directory/'context'
    save_new(context/'server.js',(root/ROOT_FILES[1]).read_bytes());save_new(context/'revision.json',(root/ROOT_FILES[0]).read_bytes())
    dockerfile='FROM '+m['base_image_id']+'\nCOPY --chown=65532:65532 server.js /app/build/server.js\nCOPY --chown=65532:65532 revision.json /app/security-config-revision.json\nLABEL security.http.revision='+sha+'\n'
    save_new(context/'Dockerfile',dockerfile.encode());tag='security-http-target:d34-'+sha[:12];iid=directory/'target.iid'
    cli.require(cli.command(['build','--platform=linux/amd64','--network=none','--pull=false','--tag',tag,'--iidfile',str(iid),str(context)],timeout=180))
    image=strict_json(cli.require(cli.command(['image','inspect',tag],timeout=10))['out'])[0];cfg=image.get('Config') or {}
    if (iid.read_text('ascii').strip() not in {image['Id'],(image.get('Descriptor') or {}).get('digest')}
        or cfg.get('Labels',{}).get('security.http.revision')!=sha or cfg.get('Entrypoint')!=['node','build/app.js']
        or image.get('Architecture')!='amd64' or image.get('Os')!='linux' or frozen(root)[1]!=sha or cli.unknown):
        raise ValueError('REVISION_BUILD_IDENTITY_NOT_CLOSED')
    value={'schema':'security-http-revision-prepared/v1','revision_id':ID,'manifest_sha256':sha,
        'server_sha256':m['server_sha256'],'base_image_id':m['base_image_id'],'image_id':image['Id'],
        'docker_sha256':file_sha(DOCKER),'target_started':False,'preparation_directory':directory.relative_to(root).as_posix(),
        'identity_kind':'local_docker_image_id_not_registry_digest'}
    save_new(directory/'prepared.json',c.encoded(value));save_new(receipt(root),c.encoded(value));return inspect(root)

if __name__=='__main__':
    import argparse,json
    p=argparse.ArgumentParser();p.add_argument('--execute',action='store_true');a=p.parse_args();root=workspace_root(__file__)
    print(json.dumps(prepare(root) if a.execute else inspect(root),ensure_ascii=False))
