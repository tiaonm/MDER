"""固定上游源码取件；只读ZIP，不安装依赖或执行资料中的任何代码。"""
from pathlib import Path
import hashlib
import json
import os
import shutil
import sys
import threading
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[3]
for part in ('src', 'tests', 'tests/verification'):
    sys.path.insert(0, str(ROOT / part))
import psutil
from product_console.security import contracts as c
from verification.d132.scratch import ScratchLease
from verification.d132.acceptance import process_observer
from verification.d134.materials import read_source_archive

HOME = ROOT / 'runtime/d134'
PROJECTS = (
    ('breakableflask', 'stephenbradshaw/breakableflask', '553e8b2f51c14f259f565d5df478339c366a9172'),
    ('dvna', 'appsecco/dvna', '9ba473add536f66ac9007966acb2a775dd31277a'),
)
MAX_ARCHIVE = 8 * 1024 * 1024


def put(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream:
        stream.write(value if type(value) is bytes else c.encoded(value))
        stream.flush()
        os.fsync(stream.fileno())


def ref(path):
    raw = path.read_bytes()
    return {'path': path.relative_to(ROOT).as_posix(), 'bytes': len(raw), 'sha256': c.digest(raw)}


def fetch(url, destination):
    """网络与解压预算不同；固定官方端点，禁止不受控重定向或无限流。"""
    request = urllib.request.Request(url, headers={'User-Agent': 'project-source-evaluation/1'})
    with urllib.request.urlopen(request, timeout=30) as response, destination.open('xb') as stream:
        if not response.geturl().startswith('https://codeload.github.com/'):
            raise ValueError('D134_UNEXPECTED_DOWNLOAD_ORIGIN')
        total = 0
        for block in iter(lambda: response.read(65536), b''):
            total += len(block)
            if total > MAX_ARCHIVE:
                raise ValueError('D134_ARCHIVE_TRANSFER_LIMIT')
            stream.write(block)
        stream.flush(); os.fsync(stream.fileno())


def main():
    out = HOME / 'acquisition-r1'
    out.mkdir(parents=True, exist_ok=False)
    plan = {'schema': 'd134-source-acquisition-plan/1', 'projects': [
        {'name': name, 'repository': repo, 'revision': revision,
         'archive_url': 'https://codeload.github.com/' + repo + '/zip/' + revision}
        for name, repo, revision in PROJECTS],
        'archive_transfer_limit_each': MAX_ARCHIVE, 'target_starts': 0, 'model_calls': 0,
        'formal_checks_started': False, 'formal_C_reserve_unchanged': 2147483648}
    put(out / 'plan.json', plan)
    lease = None
    value = {'schema': 'd134-source-acquisition/1', 'passed': False, 'projects': [],
             'Docker_calls': 0, 'target_starts': 0, 'model_calls': 0}
    try:
        # 此门仅防止小型取件记录填满盘，不是正式验收门；正式派发仍需C盘2GiB。
        if shutil.disk_usage(ROOT).free < 16 * 1024 * 1024:
            raise ValueError('D134_METADATA_DISK_UNSAFE')
        if shutil.disk_usage('D:/').free < 2147483648:
            raise ValueError('D134_TEMPORARY_DISK_UNSAFE')
        lease = ScratchLease(ROOT, observer=process_observer(time.time(), set(psutil.pids()),
                            {t.ident for t in threading.enumerate()}))
        value['scratch_path'] = str(lease.path)
        with lease.environment():
            for row in plan['projects']:
                archive = lease.temp / (row['name'] + '.zip')
                fetch(row['archive_url'], archive)
                material = read_source_archive(archive)
                if not material['selected']:
                    raise ValueError('D134_NO_SELECTED_SOURCE')
                for raw in material['selected'].values():
                    raw.decode('utf-8-sig')
                project = HOME / 'holdout-private' / row['name']
                # 保留整个小型下载原件；C盘无保存余量时保留D租约，不丢输入换完成。
                if shutil.disk_usage(ROOT).free < 16 * 1024 * 1024 + archive.stat().st_size + 2 * 1024 * 1024:
                    raise ValueError('D134_SOURCE_PERSISTENCE_DISK_UNSAFE')
                put(project / 'upstream.zip', archive.read_bytes())
                for path, raw in material['selected'].items():
                    put(project / 'source' / path, raw)
                sources = [ref(project / 'source' / p) for p in material['selected']]
                put(project / 'inventory.json', material['inventory'])
                put(project / 'metadata.json', material['metadata'])
                registered = {**row, 'archive': ref(project / 'upstream.zip'),
                              'prefix': material['prefix'], 'sources': sources,
                              'inventory': ref(project / 'inventory.json'),
                              'metadata': ref(project / 'metadata.json'),
                              'used_for_development': False, 'first_analysis_run': None}
                put(project / 'identity.json', registered)
                value['projects'].append(registered)
        put(out / 'evidence.json', value)
        cleanup = lease.cleanup(resources_released=True, evidence_saved=True)
        value.update(cleanup=cleanup, passed=cleanup['deleted'] and not lease.path.exists())
    except Exception as error:
        value.update(error_type=type(error).__name__, error=str(error),
                     scratch_retained=lease is not None and lease.path.exists())
    put(out / 'result.json', value)
    print(json.dumps({'passed': value['passed'], 'projects': len(value['projects']),
                      'result': str(out / 'result.json')}, ensure_ascii=False))
    return 0 if value['passed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
