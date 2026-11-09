"""固定 Acorn 普通静态解析子进程；源码不执行，字节错误、期限和退出责任均显式保留。"""
from dataclasses import dataclass, field
import base64
import binascii
from hashlib import sha256, sha512
import json
import os
from pathlib import Path
import stat
import subprocess
import threading
import time

MAX_FILES, MAX_FILE_BYTES, MAX_PROJECT_BYTES = 128, 262144, 4194304
NODE_PATH = 'C:/Program Files/nodejs/node.exe'
ROOT = Path(__file__).resolve().parents[3]
HELPER = Path(__file__).with_name('parse.mjs')
VENDOR = ROOT / 'tools/vendor/acorn-8.15.0'
ARTIFACT_LIMIT = 2097152
ARTIFACT_MEMBERS = frozenset({'package/dist/acorn.mjs', 'package/package.json', 'package/LICENSE',
                              'version-metadata.json', 'acorn-8.15.0.tgz'})
UPSTREAM_TARBALL = 'https://registry.npmjs.org/acorn/-/acorn-8.15.0.tgz'


@dataclass(frozen=True)
class ParserFailure:
    reason: str
    detail: str = ''
    point: dict | None = None


@dataclass
class ParseBatch:
    trees: dict = field(default_factory=dict)
    errors: dict = field(default_factory=dict)
    receipts: list = field(default_factory=list)
    stdout: bytes = b''
    stderr: bytes = b''


def dependency_paths():
    """准确只读制品依赖；不存在的 Acorn 也列出，不能拿缺失当解析通过。"""
    return [str(HELPER), str(VENDOR / 'package/dist/acorn.mjs'),
            str(VENDOR / 'package/package.json'), str(VENDOR / 'package/LICENSE'),
            str(VENDOR / 'version-metadata.json'), str(VENDOR / 'acorn-8.15.0.tgz'),
            str(VENDOR / 'artifact-manifest.json')]


class _ArtifactInvalid(ValueError):
    def __init__(self, reason, detail=''):
        self.reason, self.detail = reason, detail
        super().__init__(reason)


def artifact_failure():
    """固定 VENDOR 的纯只读完整门；ready 与真正派发 parser 共用，不运行 Node。

    完整五件都按冻结 manifest 的 bytes/SHA 闭合；metadata/压缩原件不能在分析
    时被悄悄省去。此门只证明给定本地制品一致性，不宣称发布者签名或能力验收。
    """
    try:
        root, home = ROOT.absolute(), VENDOR.absolute()
        if (str(VENDOR).startswith(('\\\\', '//')) or str(home).startswith(('\\\\', '//')) or
                '..' in home.parts or not home.is_relative_to(root)):
            raise _ArtifactInvalid('parser_artifact_path', 'vendor must be local and inside the fixed root')

        def read(relative):
            path = home / relative
            # 先核本地祖先而后读，不能先 .resolve() 到一个父级 reparse/UNC 目标。
            cursor = path
            while True:
                if not cursor.is_relative_to(root):
                    raise _ArtifactInvalid('parser_artifact_path', relative)
                info = cursor.lstat()
                if (getattr(info, 'st_file_attributes', 0) &
                        getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 1024) or stat.S_ISLNK(info.st_mode)):
                    raise _ArtifactInvalid('parser_artifact_path', relative)
                if cursor == root:
                    break
                cursor = cursor.parent
            resolved = path.resolve(strict=True)
            if (str(resolved).startswith(('\\\\', '//')) or not resolved.is_relative_to(root.resolve(strict=True)) or
                    not resolved.is_relative_to(home.resolve(strict=True))
                    or not resolved.is_file()):
                raise _ArtifactInvalid('parser_artifact_path', relative)
            size = path.stat().st_size
            if size <= 0 or size > ARTIFACT_LIMIT or relative in {
                    'artifact-manifest.json', 'package/package.json', 'version-metadata.json'} and size > MAX_FILE_BYTES:
                raise _ArtifactInvalid('parser_dependency_budget', relative)
            with path.open('rb') as handle:
                raw = handle.read(ARTIFACT_LIMIT + 1)
            if len(raw) != size or len(raw) > ARTIFACT_LIMIT:
                raise _ArtifactInvalid('parser_dependency_budget', relative)
            return raw

        def pairs(values):
            result = {}
            for key, value in values:
                if key in result:
                    raise _ArtifactInvalid('parser_artifact_identity', 'duplicate_json_key')
                result[key] = value
            return result

        def invalid_constant(_value):
            raise _ArtifactInvalid('parser_artifact_identity', 'nonfinite_json_value')

        def document(raw):
            return json.loads(raw.decode('utf-8-sig', errors='strict'),
                              object_pairs_hook=pairs, parse_constant=invalid_constant)

        manifest = document(read('artifact-manifest.json'))
        if (type(manifest) is not dict or manifest.get('schema') != 'e24-acorn-artifact/1' or
            manifest.get('name') != 'acorn' or manifest.get('version') != '8.15.0' or
            manifest.get('license') != 'MIT' or type(manifest.get('files')) is not list):
            raise _ArtifactInvalid('parser_artifact_identity')
        rows = {}
        for row in manifest['files']:
            if (type(row) is not dict or set(row) != {'path', 'bytes', 'sha256'} or
                type(row.get('path')) is not str or row['path'] not in ARTIFACT_MEMBERS or
                row['path'] in rows or type(row.get('bytes')) is not int or row['bytes'] <= 0 or
                type(row.get('sha256')) is not str or len(row['sha256']) != 64 or
                any(char not in '0123456789abcdef' for char in row['sha256'])):
                raise _ArtifactInvalid('parser_artifact_members')
            rows[row['path']] = row
        if set(rows) != ARTIFACT_MEMBERS:
            raise _ArtifactInvalid('parser_artifact_members')
        raw_files, total = {}, 0
        for relative in sorted(ARTIFACT_MEMBERS):
            raw = read(relative)
            total += len(raw)
            if total > ARTIFACT_LIMIT:
                raise _ArtifactInvalid('parser_dependency_budget', 'complete fixed artifact population')
            if len(raw) != rows[relative]['bytes'] or sha256(raw).hexdigest() != rows[relative]['sha256']:
                raise _ArtifactInvalid('parser_artifact_hash', relative)
            raw_files[relative] = raw
        package = document(raw_files['package/package.json'])
        if (type(package) is not dict or package.get('name') != 'acorn' or
            package.get('version') != '8.15.0' or package.get('license') != 'MIT'):
            raise _ArtifactInvalid('parser_dependency_identity')
        metadata = document(raw_files['version-metadata.json'])
        if (type(metadata) is not dict or metadata.get('name') != 'acorn' or
            metadata.get('version') != '8.15.0' or metadata.get('license') != 'MIT' or
            type(metadata.get('dist')) is not dict or metadata['dist'].get('tarball') != UPSTREAM_TARBALL):
            raise _ArtifactInvalid('parser_metadata_identity')
        integrity = metadata['dist'].get('integrity')
        if type(integrity) is not str or not integrity.startswith('sha512-'):
            raise _ArtifactInvalid('parser_metadata_identity', 'sha512 required')
        try:
            expected = base64.b64decode(integrity[7:], validate=True)
        except (ValueError, binascii.Error) as error:
            raise _ArtifactInvalid('parser_metadata_identity', str(error)) from error
        if len(expected) != 64 or sha512(raw_files['acorn-8.15.0.tgz']).digest() != expected:
            raise _ArtifactInvalid('parser_metadata_integrity')
        license_raw = raw_files['package/LICENSE']
        if b'MIT' not in license_raw or b'Permission is hereby granted' not in license_raw:
            raise _ArtifactInvalid('parser_license_identity')
        return None
    except _ArtifactInvalid as error:
        return ParserFailure(error.reason, error.detail)
    except FileNotFoundError as error:
        return ParserFailure('parser_dependency_missing', str(error))
    except (OSError, UnicodeError, ValueError, RecursionError) as error:
        return ParserFailure('parser_artifact_identity', str(error))


def parse_project(files, *, deadline=None, node_path=None):
    """串行一次 parser 承载全快照；deadline 是 monotonic 绝对秒，最高仍为本次 5 秒。

    4MiB 是原源码总量，128/256KiB 是文件界限；AST stdout 另受固定 32MiB
    捕获上限约束而非新增源码额度。保留原 stdout/stderr bytes，UTF-8 错误不替换。
    """
    started = time.monotonic()
    deadline = min(deadline if deadline is not None else started + 5.0, started + 5.0)
    batch = ParseBatch()

    def fail_all(reason, detail=''):
        batch.trees.clear()
        for path in files if type(files) is dict else ('<project>',):
            batch.errors.setdefault(path, ParserFailure(reason, detail))
        return batch

    if type(files) is not dict or len(files) > MAX_FILES:
        return fail_all('project_file_budget')
    if any(type(path) is not str or type(raw) is not bytes for path, raw in files.items()):
        return fail_all('source_contract')
    if sum(len(raw) for raw in files.values()) > MAX_PROJECT_BYTES:
        return fail_all('project_byte_budget')
    rows = []
    for path, raw in sorted(files.items()):
        if len(raw) > MAX_FILE_BYTES:
            batch.errors[path] = ParserFailure('file_byte_budget')
            continue
        try:
            source = raw.decode('utf-8', errors='strict')
        except UnicodeDecodeError as error:
            batch.errors[path] = ParserFailure('source_utf8_invalid', str(error))
            continue
        rows.append({'path': path, 'source': source})
    if not rows:
        return batch
    binary = Path(node_path or NODE_PATH)
    artifact = VENDOR / 'artifact-manifest.json'
    failure = artifact_failure()
    if failure is not None:
        return fail_all(failure.reason, failure.detail)
    if not binary.is_file() or not HELPER.is_file():
        return fail_all('parser_dependency_missing', 'fixed node and vendored acorn/8.15.0 are required')
    payload = json.dumps({'schema': 'e24-js-parser-input/1', 'files': rows},
                         ensure_ascii=False, separators=(',', ':')).encode('utf-8')
    if deadline - time.monotonic() <= 0.2:
        return fail_all('parser_deadline')
    output, diagnostic, overflow = [], [], threading.Event()
    process = None
    try:
        # 只清本子进程环境；宿主 NODE_OPTIONS/loader/coverage 不得偷偷执行 hook 或写文件。
        environment = {key: value for key, value in os.environ.items()
                       if not key.upper().startswith('NODE_') and key.upper() not in
                       {'OPENSSL_CONF', 'OPENSSL_MODULES', 'UV_THREADPOOL_SIZE'}}
        process = subprocess.Popen([str(binary), '--max-old-space-size=192', str(HELPER)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            cwd=str(HELPER.parent), env=environment,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))

        def read(stream, chunks, limit):
            count = 0
            try:
                while True:
                    block = stream.read(65536)
                    if not block:
                        break
                    count += len(block)
                    if count > limit:
                        overflow.set()
                        process.kill()
                        break
                    chunks.append(block)
            except (OSError, ValueError):
                overflow.set()

        def write():
            try:
                process.stdin.write(payload)
                process.stdin.close()
            except (OSError, ValueError):
                pass

        threads = [threading.Thread(target=read, args=(process.stdout, output, 32*1024*1024), daemon=True),
                   threading.Thread(target=read, args=(process.stderr, diagnostic, 262144), daemon=True),
                   threading.Thread(target=write, daemon=True)]
        for thread in threads:
            thread.start()
        timeout = False
        try:
            process.wait(timeout=max(0.001, deadline - time.monotonic() - 0.15))
        except subprocess.TimeoutExpired:
            timeout = True
            process.kill()
            try:
                process.wait(timeout=max(0.001, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                pass
        for thread in threads:
            thread.join(timeout=max(0, deadline - time.monotonic()))
        batch.stdout, batch.stderr = b''.join(output), b''.join(diagnostic)
        cleanup = process.poll() is not None and not any(thread.is_alive() for thread in threads)
        receipt = {'parser': 'acorn/8.15.0', 'pid': process.pid, 'exit_code': process.returncode,
            'cleanup_confirmed': cleanup, 'timeout': timeout, 'output_limit': overflow.is_set(),
            'elapsed_ms': int((time.monotonic()-started)*1000), 'source_execution': False,
            'stdout_bytes': len(batch.stdout), 'stderr_bytes': len(batch.stderr),
            'stdout_sha256': sha256(batch.stdout).hexdigest(), 'stderr_sha256': sha256(batch.stderr).hexdigest()}
        receipt['artifact_manifest_sha256'] = sha256(artifact.read_bytes()).hexdigest()
        receipt['node_hook_environment_cleared'] = True
        batch.receipts.append(receipt)
        if not cleanup:
            return fail_all('parser_cleanup_unknown')
        if timeout:
            return fail_all('parser_deadline')
        if overflow.is_set():
            return fail_all('parser_output_budget')
        try:
            stderr_text = batch.stderr.decode('utf-8', errors='strict')
            decoded = batch.stdout.decode('utf-8', errors='strict')
        except UnicodeDecodeError as error:
            return fail_all('parser_output_utf8_invalid', str(error))
        receipt['stderr_utf8'] = stderr_text
        if process.returncode != 0:
            return fail_all('parser_process_failed', stderr_text[:8192])
        document = json.loads(decoded)
        if (type(document) is not dict or document.get('schema') != 'e24-js-parser-output/1' or
            document.get('parser') != 'acorn/8.15.0' or type(document.get('files')) is not list):
            return fail_all('parser_output_contract')
        expected = {row['path'] for row in rows}
        seen = set()
        for row in document['files']:
            path = row.get('path') if type(row) is dict else None
            if path not in expected or path in seen:
                return fail_all('parser_output_identity')
            seen.add(path)
            if row.get('status') == 'parsed' and type(row.get('tree')) is dict and row['tree'].get('type') == 'Program':
                batch.trees[path] = row['tree']
            else:
                batch.errors[path] = ParserFailure(str(row.get('reason', 'parser_unknown')), str(row.get('detail', '')))
        if seen != expected:
            return fail_all('parser_output_missing_file')
        return batch
    except (OSError, ValueError, RecursionError) as error:
        return fail_all('parser_failure', str(error))
    finally:
        if process is not None:
            if process.poll() is None:
                process.kill()
                try:
                    process.wait(timeout=max(0.001, deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    pass
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream is not None and process.poll() is not None:
                    stream.close()
