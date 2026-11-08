"""M维护的评价资料公开目录：只暴露已核元数据，原件与逐例预期不发给引擎作者。"""
from pathlib import Path
import json
from . import contracts as c
from ..local_projects import ordinary


def material_catalog(root, workspace):
    """缺目录明确待准备；损坏目录整体拒绝，不能显示成零份或独立通过。"""
    path = ordinary(Path(root) / 'config/security-engine-evaluation-library.json')
    if not path.is_file():
        return {'materials': [], 'requirements': ['尚无本工作区已登记评价资料。']}
    raw = path.read_bytes()
    if len(raw) > 65536:
        c.fail('ENGINE_EVALUATION_LIBRARY', '评价资料目录超过读取预算。', 409)
    doc = json.loads(raw)
    c.fields(doc, {'schema', 'records'})
    c.schema(doc['schema'], 'security-engine-evaluation-library/1')
    if type(doc['records']) is not list or len(doc['records']) > 50:
        c.fail('ENGINE_EVALUATION_LIBRARY', '评价资料目录数量无效。', 409)
    items = []
    for ref in doc['records']:
        c.fields(ref, {'workspace', 'path', 'bytes', 'sha256'})
        if ref['workspace'] != workspace:
            continue
        c.sha(ref['sha256'])
        if type(ref['bytes']) is not int or not 0 < ref['bytes'] <= 65536:
            c.fail('ENGINE_EVALUATION_LIBRARY', '评价资料公开元数据大小无效。', 409)
        source = ordinary(Path(root) / c.relative_path(ref['path']))
        if source.stat().st_size != ref['bytes']:
            c.fail('ENGINE_EVALUATION_LIBRARY_CHANGED', '评价资料公开原件大小已变化。', 409)
        body = source.read_bytes()
        if len(body) != ref['bytes'] or c.digest(body) != ref['sha256']:
            c.fail('ENGINE_EVALUATION_LIBRARY_CHANGED', '评价资料公开原件已变化。', 409)
        value = json.loads(body)
        c.fields(value, {'schema', 'id', 'name', 'workspace', 'sha256', 'summary', 'qualification', 'contents_withheld_from_engine_author'})
        if (value['schema'] != 'security-engine-evaluation-dataset-view/1' or value['workspace'] != workspace
                or value['contents_withheld_from_engine_author'] is not True):
            c.fail('ENGINE_EVALUATION_LIBRARY_SCOPE', '资料目录与公开范围不符。', 409)
        # 目录从不颁发准入；实际可信审核/真实引擎效果和发布由各自服务另核。
        items.append({'id': value['id'], 'name': value['name'], 'sha256': value['sha256'],
                      'summary': value['summary'], 'qualification': value['qualification'],
                      'contents_withheld_from_engine_author': True})
    return {'materials': items, 'requirements': [
        '当前登记%s份参考资料；原字节/预期身份和真实独立效果分别核实。' % len(items),
        '需要适用机制的可靠正负例、未用于开发的隔离证明及M保存的明确审核。',
        # 资料目录不是执行账本；加入新运行后也不能继续静态宣称“一次都未执行”。
        '实际执行、方法版本与独立资格以相应运行和审核原件为准；不从资料登记或旧成绩推导泛化通过。']}
