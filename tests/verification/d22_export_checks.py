# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
# 联合交付导出器的离线夹具与旧原件回读检查源码；本轮不运行导出、线程池或任何断言。
"""Repeatable offline export fixtures and read-only historical quality data."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from datetime import datetime, timezone
from html.parser import HTMLParser
from io import BytesIO
import json
from pathlib import Path
import sys
from urllib.parse import unquote
import uuid
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import joint_delivery_export as je, imported_tests as it, followup_evidence as fe
from product_console.material_analysis import analyze
from product_console.store import StoreError


# 仅用HTMLParser提取href及script元素数，不启动浏览器或执行材料内标签。
class Links(HTMLParser):
    # 每份报告单独收链接，不能借上一份链接集合掩盖缺项。
    def __init__(self):
        super().__init__()
        self.links, self.scripts = [], 0

    # 记录实际解析到的脚本和链接，不能只按字符串搜索统计。
    def handle_starttag(self, tag, attrs):
        if tag == 'script':
            self.scripts += 1
        if tag == 'a':
            self.links.append(dict(attrs)['href'])


# 合成材料故意含标签文本以核转义；假ID／摘要只为渲染夹具，不代表真实审核事实。
def material_fixture():
    subject = {'id': 'engineering-asset', 'name': '<script>alert("fixture")</script> & material',
               'kind': 'asset_group', 'row_version': 1, 'revision': 'fixture-v1'}
    materials = [{'name': '<b>fixture</b>', 'source': '工程夹具提供者', 'version': 'v1',
        'content': '适用范围：工程夹具。\n登录权限应按岗位分配。\n<script>not executable</script>'}]
    plan = {'id': 'mp-' + '1' * 32, 'created_at': '2026-10-28T00:00:00+00:00', 'subject': subject,
            'materials': materials, 'analysis': analyze(materials), 'integrity_sha256': '2' * 64}
    confirmation = {'id': 'mc-' + '3' * 32, 'created_at': plan['created_at'], 'plan_id': plan['id'],
        'plan_sha256': plan['integrity_sha256'], 'integrity_sha256': '4' * 64, 'notice': '取舍不代表控制验证。',
        'decisions': [{'candidate_id': row['id'], 'choice': 'defer', 'note': '<img src=x> 待提供原件'} for row in plan['analysis']['candidates']]}
    projection = {'schema': 'joint-delivery-projection/v1', 'selection': {},
        'relation': {'kind': 'material_only', 'same_target_verified': False, 'explanation': '工程资产材料单独交付。'},
        'quality': None, 'material': {'subject': subject, 'plan': plan, 'confirmation': confirmation, 'repairs': [], 'gaps': []},
        'missing': [{'id': 'quality', 'explanation': '未选择质量来源。'}], 'limitations': ['工程夹具不构成客户控制验证。'], 'sha256': '5' * 64}
    core = {'record_type': 'joint_delivery.v1', 'id': 'jd-' + '6' * 32, 'title': '<script>fixture</script> & review',
        'created_at': plan['created_at'], 'producer_version': '0.14.0rc1', 'projection': projection, 'content_sha256': '7' * 64}
    files = {'material/plan.json': je._encoded(plan), 'material/materials/material-001.txt': materials[0]['content'].encode(),
             'material/confirmation.json': je._encoded(confirmation), 'followup/repairs.json': b'[]\n'}
    return core, files


# 只读两个固定历史质量运行的原件构造导出输入，不重新运行测试，也不修改旧失败。
def quality_fixture():
    new_id, old_id = 'd18-501c189592d74128baea77ed8a051997', 'd18-31173c77b6d044238b60c3c959cce9bb'
    # 从事件链恢复任务，再经followup_evidence核实际来源，不能只读旧report摘要。
    def read_run(job_id):
        folder = ROOT / 'runtime/d18/jobs' / job_id
        job = it.event_state(folder)[0]
        return fe.read_run(ROOT, folder, job, job['workspace'])
    new, old = read_run(new_id), read_run(old_id)
    assert new['evidence_ready'] and old['evidence_ready']
    subject = {'id': new['project_id'], 'kind': 'project', 'name': '已有质量原件的只读工程夹具',
               'row_version': new['project_version'], 'revision': 'fixture-source'}
    planning = json.loads((ROOT / 'runtime/d18/jobs' / new_id / 'original/inputs/plan.json').read_bytes())
    comparison = {'id': 'fc-' + '1' * 32, 'created_at': '2026-10-28T00:00:00+00:00', 'sha256': '2' * 64,
        'baseline': old, 'candidate': new, 'analysis': fe.compare_runs(old, new), 'repair_id': None,
        'notice': '工程夹具只读比较，不改变旧结果。', 'remaining_gaps': []}
    projection = {'schema': 'joint-delivery-projection/v1', 'selection': {},
        'relation': {'kind': 'quality_only', 'same_target_verified': False, 'explanation': '仅选择质量来源。'},
        'quality': {'subject': subject, 'import_id': new['import_id'], 'run': new, 'planning': planning,
                    'comparison': comparison, 'repairs': [], 'gaps': []}, 'material': None,
        'missing': [{'id': 'material', 'explanation': '未选择材料来源。'}], 'limitations': ['只读工程导出夹具，无新执行。'], 'sha256': '3' * 64}
    core = {'record_type': 'joint_delivery.v1', 'id': 'jd-' + '4' * 32, 'title': '工程导出验证',
        'created_at': '2026-10-28T00:00:00+00:00', 'producer_version': '0.14.0rc1', 'projection': projection, 'content_sha256': '5' * 64}
    with zipfile.ZipFile(ROOT / 'runtime/d18/jobs' / new_id / 'customer.zip') as archive:
        files = {'quality/current/' + name: archive.read(name) for name in archive.namelist()}
    files.update({'quality/planning.json': je._encoded(planning), 'followup/comparison.json': je._encoded(comparison), 'followup/repairs.json': b'[]\n'})
    return core, files


# 盘点两个旧任务全部原字节供前后比较，导出检查不能回写这些事实。
def historical_hashes():
    return {path.relative_to(ROOT).as_posix(): je._digest(path.read_bytes())
        for job_id in ('d18-501c189592d74128baea77ed8a051997', 'd18-31173c77b6d044238b60c3c959cce9bb')
        for path in (ROOT / 'runtime/d18/jobs' / job_id).rglob('*') if path.is_file()}


# 若显式执行才产出新工程检查记录；合成材料、旧质量原件、并发确定性及拒绝分支分开核。
def main():
    started = datetime.now(timezone.utc)
    folder = ROOT / 'runtime/d22/export-checks' / (started.strftime('%Y%m%dT%H%M%SZ') + '-' + uuid.uuid4().hex[:8])
    folder.mkdir(parents=True, exist_ok=False)
    product = working_path(ROOT, 'product_console/joint_delivery_export.py')
    before, originals = je._digest(product.read_bytes()), historical_hashes()
    result = {'schema': 'd22-offline-export-checks/v1', 'started_at': started.isoformat(), 'passed': False, 'checks': [],
        'target_executions': 0, 'external_requests': 0, 'database_access': False, 'scope': 'Synthetic material and read-only historical quality evidence; no saved product delivery.'}
    # 每项具名记录后断言，异常保留failed和已经发生的检查。
    def check(name, passed):
        result['checks'].append({'name': name, 'passed': bool(passed)})
        assert passed, name
    try:
        core, files = material_fixture()
        html, archive_raw = je.build_exports(core, files)
        check('all_dynamic_html_escaped', b'<script>' not in html and b'<img src=x>' not in html and b'&lt;script&gt;' in html and b'&lt;img src=x&gt;' in html)
        check('material_choices_references_and_missing_side_visible', all(text.encode() in html for text in
              ['暂缓', '未选择质量来源', '材料提及引用', '明确要求引用', '范围描述引用', '行 2', '不是控制实施验证']))
        links = Links(); links.feed(html.decode())
        with zipfile.ZipFile(BytesIO(archive_raw)) as archive:
            check('all_material_report_links_resolve', all(unquote(link) in archive.namelist() for link in links.links))
            check('all_source_bytes_unchanged', all(archive.read(name) == raw for name, raw in files.items()))
            manifest = json.loads(archive.read('manifest.json'))
            check('manifest_complete_and_exact', set(archive.namelist()) == {row['path'] for row in manifest['files']} | {'manifest.json'}
                  and all(je._digest(archive.read(row['path'])) == row['sha256'] and len(archive.read(row['path'])) == row['bytes'] for row in manifest['files']))
            check('fixed_zip_order_and_timestamp', archive.namelist() == sorted(archive.namelist()) and all(row.date_time == (1980, 1, 1, 0, 0, 0) for row in archive.infolist()))
        check('no_active_script_elements', links.scripts == 0)
        # 并发多次输入顺序变化仍须得到同字节HTML／ZIP，核纯渲染不依赖可变共享状态。
        with ThreadPoolExecutor(max_workers=3) as pool:
            generated = list(pool.map(lambda _: je.build_exports(deepcopy(core), dict(reversed(list(files.items())))), range(6)))
        check('six_concurrent_exports_are_byte_deterministic', all(item == (html, archive_raw) for item in generated))
        # 相对逃逸、保留名、大小写、文件目录、派生JSON路径及嵌套包均须拒绝，不能只验合法包能读。
        for name, extra in [('relative_escape', {'../outside': b'x'}), ('reserved_conflict', {'index.html': b'x'}),
            ('case_collision', {'quality/current/A.txt': b'a', 'quality/current/a.txt': b'b'}),
            ('file_directory_collision', {'quality/current/A': b'a', 'quality/current/a/child.txt': b'b'}),
            ('actual_final_json_host_path', {'quality/current/path.json': je._encoded({'path': 'C:\\Users\\engineering\\hidden.txt'})}),
            ('nested_archive', {'quality/current/nested.zip': archive_raw})]:
            rejected = False
            try:
                je.build_exports(core, {**files, **extra})
            except StoreError:
                rejected = True
            check(name + '_refused', rejected)
        invalid = deepcopy(core); invalid['projection']['material']['confirmation']['plan_sha256'] = '0' * 64
        rejected = False
        try:
            je.build_exports(invalid, files)
        except StoreError:
            rejected = True
        check('wrong_plan_confirmation_refused', rejected)
        result['material_fixture'] = {'html_bytes': len(html), 'zip_bytes': len(archive_raw), 'html_sha256': je._digest(html), 'zip_sha256': je._digest(archive_raw)}
        core, files = quality_fixture()
        html, archive_raw = je.build_exports(core, files)
        links = Links(); links.feed(html.decode())
        with zipfile.ZipFile(BytesIO(archive_raw)) as archive:
            check('historical_quality_all_links_resolve', all(unquote(link) in archive.namelist() for link in links.links))
            check('historical_quality_no_internal_runtime_links', not any(link.startswith('runtime/') for link in links.links))
            check('historical_junit_raw_bytes_preserved', archive.read('quality/current/original/tests/junit.xml') == files['quality/current/original/tests/junit.xml'])
        check('report_recovery_is_not_target_repair', '不能作为目标业务缺陷已修复'.encode() in html)
        check('old_error_status_remains_visible', '旧任务状态'.encode() in html and b'error' in html)
        check('missing_material_explicit', '本次未选择材料来源'.encode() in html)
        check('internal_original_boundary_explicit', '内部留存或本包未收录'.encode() in html)
        result['historical_quality_fixture'] = {'html_bytes': len(html), 'zip_bytes': len(archive_raw), 'relative_links': len(links.links),
            'actual_prior_run_cases': 27, 'html_sha256': je._digest(html), 'zip_sha256': je._digest(archive_raw)}
        check('product_source_unchanged', je._digest(product.read_bytes()) == before)
        # 导出完成回读全部旧原件，展示加工不得改写执行事实。
        check('historical_originals_unchanged', originals == historical_hashes())
        result['passed'] = True
    except Exception as exc:
        result['error'] = type(exc).__name__ + ':' + str(exc)
    result.update(finished_at=datetime.now(timezone.utc).isoformat(), check_count=len(result['checks']), source_sha256=je._digest(Path(__file__).read_bytes()),
                  product_sha256_before=before, product_sha256_after=je._digest(product.read_bytes()), originals_sha256=je._digest(je._encoded(originals)))
    with (folder / 'result.json').open('x', encoding='utf-8') as output:
        json.dump(result, output, ensure_ascii=False, indent=2, sort_keys=True); output.write('\n')
    print(json.dumps({'passed': result['passed'], 'checks': result['check_count'], 'result': str(folder / 'result.json'), 'error': result.get('error')}, ensure_ascii=False))
    return 0 if result['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
