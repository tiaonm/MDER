# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Download ONE fixed public source archive; never run its code or installers."""
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import stat
import urllib.request
import zipfile

ROOT = Path(__file__).resolve().parents[2]
HOME = ROOT / 'runtime/d111/nosql-template-20261103-v1/third-source'
REPOSITORY = 'snyk-labs/nodejs-goof'
TAG = '1.0.1'
COMMIT = '921250ba01a8e947f280c410eef5c0ea53328710'


def run():
    HOME.mkdir(parents=True, exist_ok=False)
    events = []
    def fetch(url, name):
        with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'D111-fixed-source-intake'}), timeout=45) as response:
            body = response.read(32 * 1024 * 1024 + 1)
            if len(body) > 32 * 1024 * 1024: raise ValueError('SOURCE_ARCHIVE_LIMIT')
        (HOME / name).write_bytes(body)
        events.append({'url': url, 'path': name, 'bytes': len(body), 'sha256': hashlib.sha256(body).hexdigest()})
        return body
    try:
        tags = json.loads(fetch('https://api.github.com/repos/' + REPOSITORY + '/tags?per_page=20', 'tags.json'))
        assert any(row['name'] == TAG and row['commit']['sha'] == COMMIT for row in tags), 'FIXED_TAG_CHANGED'
        tree = json.loads(fetch('https://api.github.com/repos/' + REPOSITORY + '/git/trees/' + COMMIT + '?recursive=1', 'tree.json'))
        assert not tree['truncated']
        expected = {row['path']: row for row in tree['tree'] if row['type'] == 'blob'}
        body = fetch('https://codeload.github.com/' + REPOSITORY + '/zip/' + COMMIT, 'source.zip')
        out = HOME / 'source'; out.mkdir()
        rows, seen, total = [], set(), 0
        with zipfile.ZipFile(io.BytesIO(body)) as archive:
            for info in archive.infolist():
                if info.is_dir(): continue
                path = PurePosixPath(info.filename)
                assert not path.is_absolute() and len(path.parts) > 1 and not any(x in ('..', '.') for x in path.parts)
                name = PurePosixPath(*path.parts[1:]).as_posix()
                assert '\\' not in name and name.casefold() not in seen and not stat.S_ISLNK(info.external_attr >> 16)
                seen.add(name.casefold()); total += info.file_size
                assert total <= 64 * 1024 * 1024 and len(rows) < 1000, 'SOURCE_TREE_LIMIT'
                raw = archive.read(info); original = expected[name]
                assert hashlib.sha1(b'blob ' + str(len(raw)).encode() + b'\0' + raw).hexdigest() == original['sha'], name
                p = out / name; p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(raw)
                rows.append({'path': name, 'bytes': len(raw), 'sha256': hashlib.sha256(raw).hexdigest(), 'git_blob_sha1': original['sha']})
        assert set(row['path'] for row in rows) == set(expected)
        manifest = {'schema': 'd111-fixed-third-source/1', 'repository': 'https://github.com/' + REPOSITORY,
                    'tag': TAG, 'commit': COMMIT, 'files': sorted(rows, key=lambda row: row['path']),
                    'bytes': total, 'source_execution': False, 'installed_dependencies': False,
                    'identity_basis': 'HTTPS official tag, commit tree and every git blob; archive SHA256 retained, not a publisher signature'}
        (HOME / 'manifest.json').write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding='utf8')
        print(json.dumps({'tag': TAG, 'commit': COMMIT, 'files': len(rows), 'bytes': total}))
    except Exception as error:
        (HOME / 'failure.txt').write_text(type(error).__name__ + ': ' + str(error), encoding='utf8')
        raise
    finally:
        (HOME / 'download-log.json').write_text(json.dumps(events, ensure_ascii=False, indent=2), encoding='utf8')


if __name__ == '__main__': run()
