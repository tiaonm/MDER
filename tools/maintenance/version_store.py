"""版本清单与内容寻址存储；完整目录只是三个具名角色的必要运行投影。"""
from contextlib import contextmanager
from pathlib import Path
import hashlib
import json
import os
import re
import stat
import unicodedata
import uuid

MAX_FILES = 4096
MAX_FILE = 8 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_METADATA = 2 * 1024 * 1024


def encoded(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(',', ':'), allow_nan=False).encode('utf8')


def digest(raw): return hashlib.sha256(raw).hexdigest()


def require(ok, code):
    if not ok: raise ValueError('VERSION_STORE_' + code)


def label(value):
    require(type(value) is str and 0 < len(value) <= 160 and value.strip() == value
            and not any(ord(c) < 32 for c in value), 'VERSION')
    return value


def component_id(value):
    require(type(value) is str and re.fullmatch('[a-z][a-z0-9._-]{0,79}', value), 'COMPONENT')
    return value


def relative(value):
    require(type(value) is str and 0 < len(value) <= 240
            and value == unicodedata.normalize('NFC', value)
            and not value.startswith('/') and not any(c in value for c in '\\:*?<>|"')
            and not any(ord(c) < 32 for c in value), 'PATH')
    parts = value.split('/')
    require(len(parts) <= 20 and all(p not in ('', '.', '..') and p == p.rstrip(' .') for p in parts), 'PATH')
    require(all(not re.fullmatch(r'(?i:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])', p.split('.')[0]) for p in parts), 'PATH')
    return value


def path_set(names):
    folded={p.casefold() for p in names}
    require(len(folded)==len(names), 'PATH_COLLISION')
    for name in folded:
        parts=name.split('/')
        require(all('/'.join(parts[:i]) not in folded for i in range(1,len(parts))), 'FILE_DIRECTORY_COLLISION')


def ordinary(path, *, missing=False):
    """先lstat每级祖先，再读写；不能用resolve跟随链接后宣称原路径安全。"""
    path = Path(path).absolute()
    for part in reversed((path, *path.parents)):
        try: info = part.lstat()
        except FileNotFoundError:
            if missing: continue
            raise
        require(not stat.S_ISLNK(info.st_mode)
                and not getattr(info, 'st_file_attributes', 0) & 0x400, 'REPARSE_OR_LINK')
        require(stat.S_ISDIR(info.st_mode) if part != path else
                stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode), 'FILE_TYPE')
    return path


def read(path, maximum):
    path = ordinary(path)
    require(path.is_file() and path.stat().st_size <= maximum, 'READ_LIMIT')
    with path.open('rb') as stream: raw = stream.read(maximum + 1)
    require(len(raw) <= maximum, 'READ_LIMIT')
    return raw


def mkdir(path):
    path = ordinary(path, missing=True)
    path.mkdir(parents=True, exist_ok=True)
    ordinary(path)
    require(path.is_dir(), 'DIRECTORY')
    return path


def seal(payload):
    return encoded({'schema': 'version-store-envelope/1', 'payload': payload,
                    'sha256': digest(encoded(payload))})


def unseal(path):
    raw = read(path, MAX_METADATA)
    def pairs(items):
        value = {}
        for key, item in items:
            require(key not in value, 'DUPLICATE_JSON_KEY'); value[key] = item
        return value
    def bad(_): raise ValueError('VERSION_STORE_NONFINITE_JSON')
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)
    require(type(value) is dict and set(value) == {'schema', 'payload', 'sha256'}
            and value['schema'] == 'version-store-envelope/1'
            and type(value['payload']) is dict, 'ENVELOPE')
    require(raw == encoded(value) and value['sha256'] == digest(encoded(value['payload'])), 'METADATA_CHANGED')
    return value['payload']


class VersionStore:
    """只负责去重与受限物料化，不批准版本、不删除旧历史或未收尾运行。"""
    def __init__(self, vault):
        self.vault = mkdir(Path(vault))
        for name in ('blobs', 'versions', 'roles', 'projections', 'role-history'):
            mkdir(self.vault / name)

    @contextmanager
    def _lock(self):
        # 跨进程串行登记/物料化；忙时明确停止，不另起第四份执行树或猜测失效锁。
        path = ordinary(self.vault / '.store.lock', missing=True)
        with path.open('a+b') as stream:
            if stream.tell() == 0: stream.write(b'0'); stream.flush()
            require(path.stat().st_size == 1, 'LOCK_FILE')
            stream.seek(0)
            if os.name == 'nt':
                import msvcrt
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            try: yield
            finally:
                stream.seek(0)
                if os.name == 'nt': msvcrt.locking(stream.fileno(), msvcrt.LK_UNLCK, 1)
                else: fcntl.flock(stream.fileno(), fcntl.LOCK_UN)

    def _version_path(self, version):
        return self.vault / 'versions' / (digest(label(version).encode('utf8')) + '.json')

    def _blob(self, identity):
        require(type(identity) is str and re.fullmatch('[0-9a-f]{64}', identity), 'BLOB_ID')
        return self.vault / 'blobs' / identity[:2] / (identity + '.blob')

    def _write_new(self, path, raw):
        require(type(raw) is bytes, 'WRITE_BYTES');mkdir(path.parent);ordinary(path, missing=True)
        try:
            with path.open('xb') as stream:
                stream.write(raw);stream.flush();os.fsync(stream.fileno())
        except FileExistsError:
            require(read(path, len(raw)) == raw, 'IMMUTABLE_CONTENT_CHANGED')

    def _replace(self, path, raw):
        require(type(raw) is bytes and len(raw) <= MAX_METADATA, 'METADATA_LIMIT')
        ordinary(path, missing=True);temporary=path.with_name(path.name+'.'+uuid.uuid4().hex+'.new')
        self._write_new(temporary, raw)
        # 只替换本库的当前角色/投影索引；角色历史另存，版本与blob一律不覆盖。
        ordinary(path, missing=True);os.replace(temporary, path)

    def _get(self, version, _seen=None):
        seen=frozenset() if _seen is None else _seen
        require(version not in seen and len(seen)<256, 'PARENT_CYCLE_OR_DEPTH')
        value=unseal(self._version_path(version))
        require(set(value)=={'schema','version','parent','parent_sha256','files','changed_paths'}
                and value['schema']=='version-store-manifest/1' and value['version']==version, 'MANIFEST_SCHEMA')
        rows=value['files'];require(type(rows) is list and 1 <= len(rows) <= MAX_FILES, 'FILE_COUNT')
        names=[];total=0
        for row in rows:
            require(type(row) is dict and set(row)=={'path','bytes','sha256'}, 'MEMBER_SCHEMA')
            names.append(relative(row['path']))
            require(type(row['bytes']) is int and 0 <= row['bytes'] <= MAX_FILE, 'FILE_LIMIT')
            self._blob(row['sha256']);total+=row['bytes']
        require(total <= MAX_TOTAL and names==sorted(names), 'MEMBER_SET');path_set(names)
        changed=value['changed_paths'];require(type(changed) is list and len(changed)<=MAX_FILES*2
            and all(type(p) is str and relative(p)==p for p in changed)
            and changed==sorted(set(changed)), 'DELTA_PATHS')
        parent=value['parent']
        if parent is None:
            require(value['parent_sha256'] is None and changed==names, 'PARENT_BINDING')
        else:
            label(parent);require(parent!=version, 'SELF_PARENT')
            original=self._get(parent,seen|{version})
            require(value['parent_sha256']==digest(encoded(original)), 'PARENT_CHANGED')
            old={r['path']:r for r in original['files']};new={r['path']:r for r in rows}
            require(changed==sorted(p for p in old.keys()|new.keys() if old.get(p)!=new.get(p)), 'DELTA_CHANGED')
        return value

    def capture(self, version, files, parent=None):
        label(version)
        require(type(files) is dict and 1 <= len(files) <= MAX_FILES, 'FILE_COUNT')
        require(parent is None or label(parent)!=version, 'SELF_PARENT')
        names=sorted(relative(p) for p in files)
        path_set(names)
        require(all(type(files[p]) is bytes and len(files[p])<=MAX_FILE for p in names), 'SOURCE_BYTES_OR_LIMIT')
        require(sum(len(files[p]) for p in names)<=MAX_TOTAL, 'TOTAL_LIMIT')
        with self._lock():
            old=self._get(parent) if parent is not None else None
            rows=[{'path':p,'bytes':len(files[p]),'sha256':digest(files[p])} for p in names]
            before={r['path']:r for r in old['files']} if old else {};after={r['path']:r for r in rows}
            value={'schema':'version-store-manifest/1','version':version,'parent':parent,
                'parent_sha256':digest(encoded(old)) if old else None,'files':rows,
                'changed_paths':sorted(p for p in before.keys()|after.keys() if before.get(p)!=after.get(p))}
            raw=seal(value);require(len(raw)<=MAX_METADATA, 'METADATA_LIMIT')
            path=self._version_path(version)
            if path.exists():
                require(read(path, MAX_METADATA)==raw, 'VERSION_ALREADY_BOUND')
                self._get(version)
                for row in rows:require(read(self._blob(row['sha256']),row['bytes'])==files[row['path']], 'BLOB_CHANGED')
                return value
            for row in rows:self._write_new(self._blob(row['sha256']),files[row['path']])
            self._write_new(path,raw)
            return value

    def roles(self, component, current, stable, rollback):
        component_id(component);label(current)
        for version in (stable,rollback):
            if version is not None:label(version)
        with self._lock():
            for version in {current,stable,rollback}-{None}:self._get(version)
            body={'schema':'version-store-roles/1','component':component,'current':current,'stable':stable,'rollback':rollback}
            raw=seal(body);path=self.vault/'roles'/(component+'.json')
            if path.exists():
                previous=self._roles(component)
                if previous==body:return body
                self._write_new(self.vault/'role-history'/(component+'-'+digest(seal(previous))+'.json'),seal(previous))
            self._replace(path,raw)
            return body

    def _roles(self, component):
        body=unseal(self.vault/'roles'/(component_id(component)+'.json'))
        require(set(body)=={'schema','component','current','stable','rollback'}
                and body['schema']=='version-store-roles/1' and body['component']==component, 'ROLES_SCHEMA')
        label(body['current'])
        for name in ('stable','rollback'):
            if body[name] is not None:label(body[name])
        return body

    def _projections(self, component):
        path=self.vault/'projections'/(component+'.json')
        if not path.exists():return []
        body=unseal(path)
        require(set(body)=={'schema','component','items'} and body['schema']=='version-store-projections/1'
                and body['component']==component and type(body['items']) is list and len(body['items'])<=3, 'PROJECTION_INDEX')
        found=set()
        for row in body['items']:
            require(type(row) is dict and set(row)=={'version','destination','manifest_sha256'}, 'PROJECTION_INDEX')
            label(row['version']);self._blob(row['manifest_sha256'])
            require(type(row['destination']) is str and Path(row['destination']).is_absolute(), 'PROJECTION_PATH')
            require(row['version'] not in found,'PROJECTION_DUPLICATE');found.add(row['version'])
        return body['items']

    def materialize(self, component, version, dest):
        component_id(component);label(version);dest=ordinary(Path(dest),missing=True)
        require(not dest.is_relative_to(self.vault) and not self.vault.is_relative_to(dest), 'DESTINATION_OVERLAP')
        with self._lock():
            roles=self._roles(component)
            require(version in (roles['current'],roles['stable'],roles['rollback']), 'ROLE_REQUIRED')
            manifest=self._get(version);manifest_sha=digest(encoded(manifest))
            tracked=self._projections(component);existing=[]
            for row in tracked:
                previous=ordinary(Path(row['destination']),missing=True)
                if previous.exists():existing.append(row)
            same=next((row for row in existing if row['version']==version),None)
            require(same is None or (Path(same['destination'])==dest and same['manifest_sha256']==manifest_sha), 'DUPLICATE_FULL_PROJECTION')
            require(same is not None or len(existing)<3, 'THREE_PROJECTIONS_REQUIRE_ARCHIVE')
            expected={r['path']:r for r in manifest['files']};payload={}
            for name,row in expected.items():
                body=read(self._blob(row['sha256']),row['bytes'])
                require(len(body)==row['bytes'] and digest(body)==row['sha256'], 'BLOB_CHANGED');payload[name]=body
            # 所有blob和现有目标先核完，才创建任何文件；异字节、额外文件、链接均拒绝。
            if dest.exists():
                require(dest.is_dir(),'DESTINATION_TYPE')
                for path in dest.rglob('*'):
                    ordinary(path)
                    if path.is_file():
                        name=path.relative_to(dest).as_posix();require(name in expected,'DESTINATION_EXTRA')
                        require(read(path,expected[name]['bytes'])==payload[name],'DESTINATION_CHANGED')
                for name,row in expected.items():
                    target=ordinary(dest/name,missing=True)
                    if target.exists():
                        require(target.is_file(),'DESTINATION_TYPE')
                        require(read(target,row['bytes'])==payload[name],'DESTINATION_CHANGED')
            require(self._roles(component)==roles,'ROLE_CHANGED_DURING_MATERIALIZE')
            mkdir(dest)
            for name,body in payload.items():self._write_new(dest/name,body)
            require(self._roles(component)==roles,'ROLE_CHANGED_DURING_MATERIALIZE')
            # 不删除第四份或旧目录；只有外部维护核实归档并移除后，才可腾出投影名额。
            if same is None:existing.append({'version':version,'destination':str(dest),'manifest_sha256':manifest_sha})
            self._replace(self.vault/'projections'/(component+'.json'),seal({'schema':'version-store-projections/1','component':component,'items':existing}))
            return {'schema':'version-store-materialization/1','component':component,'version':version,
                    'manifest_sha256':manifest_sha,'destination':str(dest),'files':len(expected),'source_execution':False}
