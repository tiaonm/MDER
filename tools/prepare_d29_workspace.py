# D29历史范围／原件备份工具，显式运行才创建工作目录；本轮不运行或更新任何指针。
"""Preserve prior files and freeze Stage 7 scope before code or engine changes."""
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import shutil
import uuid
from product_console.security.contracts import digest

ROOT=Path(__file__).resolve().parents[1]


# 先逐份核上一版基线再备份，登记旧原件与本轮禁止项；范围JSON不是当前新的执行授权。
def main():
    stamp=datetime.now(timezone(timedelta(hours=8))).strftime('%Y%m%d-%H%M%S')
    folder=ROOT/'runtime/d29/acceptance'/('stage7-'+stamp+'-'+uuid.uuid4().hex[:8])
    folder.mkdir(parents=True,exist_ok=False)
    prior=ROOT/'runtime/d28/baselines/product-console-0.19.0rc2-stage6-stage6-20261030-021839-a409b42f.json'
    rows=json.loads(prior.read_bytes())['files']
    for row in rows:
        path=ROOT/row['path'];raw=path.read_bytes()
        # 旧版本摘要不符即停，不重写基线以适应当前工作源码。
        if digest(raw)!=row['sha256']:raise ValueError('PRIOR_BASELINE_CHANGED:'+row['path'])
        target=folder/'source-before'/row['path'];target.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(path,target)
    (folder/'source-before/manifest.json').write_text(json.dumps({'schema':'d29-backup/v1','files':rows},indent=2),encoding='utf-8')
    # 旧安全证据只盘点其大小和摘要，不复制改写结果或推断当前通过。
    original=[{'path':p.relative_to(ROOT).as_posix(),'bytes':p.stat().st_size,'sha256':digest(p.read_bytes())}
              for p in sorted((ROOT/'runtime/security/v1').rglob('*')) if p.is_file()]
    (folder/'originals-before.json').write_text(json.dumps({'files':original},indent=2),encoding='utf-8')
    (folder/'scope.json').write_text(json.dumps({'schema':'d29-scope/v1','authorization':'User requests Stage 7 implementation and testing',
        'expected_old_tasks':13,'expected_old_sources':5,'expected_old_files':len(original),
        'checks':['immutable source-bound repairs','new task versus old task and coverage-aware comparison','concurrency/idempotency',
                  'two fixed static calibration revisions','API and real browser','restart and old-byte preservation'],
        'prohibited':['target application execution','active service checks','exploitation','editing old results or labels','claiming absence is a confirmed fix']},indent=2),encoding='utf-8')
    pointer=ROOT/'runtime/d29/current-acceptance.txt'
    # 当前批次指针独占新建，重复运行不会静默替换既有批次入口。
    with pointer.open('x',encoding='utf-8') as stream:stream.write(str(folder)+'\n')
    print(json.dumps({'folder':str(folder),'old_files':len(original),'backed_up_files':len(rows)}))


if __name__=='__main__':main()
