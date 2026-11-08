"""Pure identities/encoding for offline-a1/0.2.0-rc1."""
from pathlib import Path
import base64,hashlib,json,math,re

VERSION='0.2.0-rc1'
ENGINE_VERSION='1.179.0'
PLAN_SHA='9a5f58aadebc354c33f19ae7c522d3365abc5a1920f1e132b4339e393a481fa4'
class EvidenceError(ValueError):pass
def require(v,label):
    if not v:raise EvidenceError(label)
def encoded(v):return json.dumps(v,ensure_ascii=False,sort_keys=True,separators=(',',':'),allow_nan=False).encode('utf-8')
def digest(raw):return hashlib.sha256(raw).hexdigest()
def strict_json(raw):
    def pairs(items):
        d={}
        for k,v in items:require(k not in d,'DUPLICATE_JSON_KEY');d[k]=v
        return d
    def bad(x):raise EvidenceError('NONFINITE_JSON_NUMBER:'+x)
    def number(x):
        value=float(x);require(math.isfinite(value),'NONFINITE_JSON_NUMBER');return value
    try:return json.loads(raw,object_pairs_hook=pairs,parse_constant=bad,parse_float=number)
    except (json.JSONDecodeError,UnicodeDecodeError) as exc:raise EvidenceError('MALFORMED_JSON') from exc
def typed(v):
    if v is None:return ['null']
    if type(v) is bool:return ['bool',v]
    if type(v) is int:return ['int',str(v)]
    if type(v) is float:
        require(math.isfinite(v),'FINITE_NUMBER');return ['float',repr(v)]
    if type(v) is str:return ['string',v]
    if type(v) is list:return ['array',[typed(x) for x in v]]
    require(type(v) is dict and all(type(k) is str for k in v),'STRING_KEY_OBJECT')
    return ['object',[[k,typed(v[k])] for k in sorted(v)]]
def tree_digest(v):return digest(encoded(typed(v)))
def same_tree(a,b):require(typed(a)==typed(b),'TYPED_TREE_CHANGED')
def relative_path(s):
    require(type(s) is str and s and '\\' not in s and ':' not in s,'RELATIVE_POSIX_PATH')
    parts=s.split('/');require(all(x not in {'','.','..'} for x in parts) and not s.startswith('/'),'PATH_TRAVERSAL')
    return s
def native_path(s):
    require(type(s) is str and s,'NATIVE_PATH_MISSING')
    if s.startswith('/src/'):s=s[5:]
    elif s.startswith('./'):s=s[2:]
    return relative_path(s)
def verify_file(path,row):
    raw=Path(path).read_bytes();require(len(raw)==row['bytes'] and digest(raw)==row['sha256'],'FILE_DIGEST:'+str(path));return raw
def original(record,key):
    require(key+'_base64' in record and key+'_sha256' in record,'NATIVE_ORIGINAL_MISSING:'+key)
    try:raw=base64.b64decode(record[key+'_base64'],validate=True)
    except Exception as exc:raise EvidenceError('NATIVE_BASE64_INVALID') from exc
    require(digest(raw)==record[key+'_sha256'],'NATIVE_ORIGINAL_HASH:'+key)
    return raw
def save_new(path,value):
    p=Path(path);p.parent.mkdir(parents=True,exist_ok=True)
    with p.open('xb') as f:f.write(value if type(value) is bytes else encoded(value)+b'\n')
def context(value,run_id,binding_sha):
    require(value.get('run_id')==run_id and value.get('binding_sha256')==binding_sha,'RUN_BINDING_MISMATCH')
    require(value.get('synthetic_engineering_only') is not True,'SYNTHETIC_NOT_NATIVE')
def clean_stderr(raw):return re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]','',raw.decode('utf-8',errors='strict'))
def bad_stderr(raw):
    text=clean_stderr(raw)
    return bool(re.search(r'(?im)(\bERROR\b|\bFATAL\b|no valid yaml rules|no (?:valid )?(?:rules|targets|files) to|Traceback|permission denied)',text))
