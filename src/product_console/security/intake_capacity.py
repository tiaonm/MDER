# 工作区具名容量修订，固定根、政策摘要与批准资料；不借扩容删除或迁移历史。
"""Pinned workspace-scoped capacity revision; no history or database writes."""
from pathlib import Path
import hashlib
from ..local_projects import ordinary,read_json
from . import contracts as c

PATH='project-configs/security-intake/d44-source-capacity-v1.json'
SHA256='ac6c3537051f6af3416472cacff1ce1b048926797e55af46c9fcc81c2e886649'
WORKSPACE='dc2e2fdaaacb7ce1be9814f08a4018412f5f199c27cf457a690b2e33150d523b'
CALIBRATION={'dataset_id':'python-process-crypto-models-v1',
             'dataset_sha256':'d712c1ce104802e0a5f91697282cff67dde33b91e0bdf816adc265ede4016874'}
PROPOSAL_SHA256='95cb934bb541db014c04314d614724c813e4cd389f5128ed97c01d7536675052'

# 非指定工作区保持默认；指定工作区政策缺失／变化拒绝，不能悄悄回退后改变约定范围。
def effective(root,workspace):
    base={'upload_limit':c.LIMITS['uploads'],'extension_calibration':None,
          'policy_id':'default-intake-capacity/v1','policy_sha256':None}
    if workspace!=WORKSPACE:return base
    actual=hashlib.sha256(str(Path(root).resolve()).casefold().encode('utf-8')).hexdigest()
    if actual!=WORKSPACE:c.fail('CAPACITY_ROOT_BINDING','容量修订不属于此来源根目录，未扩容。',409)
    path=ordinary(Path(root)/PATH)
    try:raw=path.read_bytes()
    except OSError:c.fail('CAPACITY_POLICY_MISSING','已配置的容量修订原件缺失，未回退或扩容。',409)
    if len(raw)>4096 or c.digest(raw)!=SHA256:c.fail('CAPACITY_POLICY_CHANGED','容量政策字节不符，未扩容。',409)
    value=read_json(path)
    c.fields(value,{'schema','id','workspace','default_upload_limit','effective_upload_limit',
                    'extension_calibration','other_limits_unchanged','proposal_sha256','history_deletion','automatic_rollback'})
    if (value['schema']!='security-intake-capacity/v1' or value['id']!='d44-source-capacity/1.0.0'
            or value['workspace']!=WORKSPACE or type(value['default_upload_limit']) is not int
            or type(value['effective_upload_limit']) is not int
            or value['default_upload_limit']!=c.LIMITS['uploads'] or c.LIMITS['uploads']!=10
            or value['effective_upload_limit']!=11 or value['extension_calibration']!=CALIBRATION
            or value['other_limits_unchanged'] is not True or value['history_deletion'] is not False
            or value['automatic_rollback'] is not False or value['proposal_sha256']!=PROPOSAL_SHA256):
        c.fail('CAPACITY_POLICY_BINDING','容量修订字段或批准来源不符，未扩容。',409)
    return {'upload_limit':11,'extension_calibration':dict(CALIBRATION),
            'policy_id':value['id'],'policy_sha256':SHA256}

# 核真实登记数和有效上限，第11条窄额度仅供绑定资料，不开放给任意新来源。
def require_room(root,workspace,registered,selected):
    if type(registered) is not int or registered<0:c.fail('CAPACITY_COUNT','来源计数无效，未继续。',409)
    value=effective(root,workspace);limit=value['upload_limit']
    if registered>=limit:
        c.fail('UPLOAD_LIMIT',f'工作区来源登记已达{limit}条上限；原件保留，不自动删除或增加额度。',409)
    if registered>=c.LIMITS['uploads'] and selected.get('calibration')!=value['extension_calibration']:
        c.fail('CAPACITY_EXTENSION_SCOPE','新增的第11条仅供已批准A2固定模型来源；其他来源未获额外容量。',409)
    return limit
