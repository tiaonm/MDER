# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Make a new customer report projection, preserving the original execution.

Execution artifacts are copied without change. The original result/report and
manifest are retained under original/execution; no query or test is rerun.
"""
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import zipfile

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'runtime/d13/runs/d13-20261026T123827Z-1c9c9b4e'
VERSION = '0.1.0rc2'


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + '\n').encode('utf-8')


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def main():
    destination = ROOT / 'runtime/d13/deliveries' / (SOURCE.name + '-report-v3')
    destination.mkdir(parents=True, exist_ok=False)
    for path in SOURCE.rglob('*'):
        if path.is_file():
            relative = path.relative_to(SOURCE)
            if relative.as_posix() in {'manifest.json', 'report.md', 'delivery.json'}:
                relative = Path('original/execution') / relative
                if path.name == 'report.md':
                    relative = relative.with_suffix('.md.raw')
            output = destination / relative
            output.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(path, output)
    value = json.loads((SOURCE / 'delivery.json').read_bytes())
    value['presentation'] = {'version': VERSION, 'generated_at': datetime.now(timezone.utc).isoformat(),
          'execution_result_ref': 'original/execution/delivery.json',
          'source_archive_sha256': sha(SOURCE.with_suffix('.zip').read_bytes()),
          'generator_sha256': sha(Path(__file__).read_bytes()), 'new_execution': False}
    (destination / 'delivery.json').write_bytes(encoded(value))
    original_report = (SOURCE / 'report.md').read_text(encoding='utf-8')
    section = ['## 先看本次结果', '',
       '**原有测试24项全部通过；应用源码有3项部署前应处理或核实的事项。**', '',
       '本次公告检查按用途区分，避免把测试环境工具的问题归给应用：', '',
       '| 范围 | 组件数 | 命中组件数 |', '| --- | --- | --- |']
    for role, label in (('runtime', '应用运行依赖'), ('test', '测试依赖'), ('tooling', '测试环境工具链')):
        rows = [r for r in value['security']['components'] if role in r['roles']]
        section.append(f"| {label} | {len(rows)} | {sum(r['status']=='matched' for r in rows)} |")
    section += ['', '**工具链处理建议：** 本次基础镜像中的pip 25.0.1命中公告范围；它不是Flaskr业务依赖，也未被证明可在此应用运行期利用。应按公告修复范围更新测试基础环境，再在新环境复跑并保留本次原结果。', '',
       '| 命中组件 | 公告分组（同源别名不重复算组件） |', '| --- | --- |']
    for row in value['security']['components']:
        if row['status'] == 'matched':
            groups = row.get('matched_advisory_alias_groups', [])
            for group in groups:
                names = ', '.join('[' + identifier + '](https://osv.dev/vulnerability/' + identifier + ')' for identifier in group)
                section.append(f"| {row['name']} {row['version']}（{', '.join(row['roles'])}） | {names} |")
    section += ['', '下面保留完整测试、依赖明细、源码条件风险和证据入口；源码风险与公告命中分别统计。', '']
    body = original_report.replace('## 项目已有测试', '\n'.join(section) + '\n## 项目已有测试', 1)
    (destination / 'report.md').write_text(body, encoding='utf-8')
    members = [{'path': p.relative_to(destination).as_posix(), 'bytes': p.stat().st_size, 'sha256': sha(p.read_bytes())}
               for p in sorted(destination.rglob('*')) if p.is_file()]
    (destination / 'manifest.json').write_bytes(encoded({'schema': 'project-check-manifest/v1', 'files': members,
                      'file_count': len(members), 'payload_bytes': sum(x['bytes'] for x in members)}))
    with zipfile.ZipFile(destination.with_suffix('.zip'), 'x', compression=zipfile.ZIP_DEFLATED) as archive:
        for path in sorted(destination.rglob('*')):
            if path.is_file():
                archive.write(path, path.relative_to(destination).as_posix())
    print(json.dumps({'folder': str(destination), 'archive': str(destination.with_suffix('.zip')), 'new_execution': False}, ensure_ascii=False))


if __name__ == '__main__':
    main()
