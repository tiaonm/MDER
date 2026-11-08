"""Source equality for reusing registered controls; never bypass intake limits."""
import base64
from hashlib import sha256


def frozen_subset(entries, oracle):
    """Exact subset, not a newly uploaded or silently modified source set."""
    known={r['path']:r for r in oracle}
    if len(known)!=len(oracle) or len({e['path'] for e in entries})!=len(entries):
        raise ValueError('D111_DUPLICATE_SCOPE')
    chosen=[]
    for entry in entries:
        if entry['path'] not in known:raise ValueError('D111_EXTRA_SOURCE')
        row=known[entry['path']];raw=base64.b64decode(row['source_base64'],validate=True)
        if (len(raw),sha256(raw).hexdigest())!=(entry['bytes'],entry['sha256']):
            raise ValueError('D111_REUSED_SOURCE_CHANGED')
        chosen.append(row)
    return chosen


def compare(oracle, raw):
    if len(raw['coverage'])!=len(oracle):raise ValueError('D111_MISSING_COVERAGE')
    chosen=frozen_subset(raw['coverage'],oracle)
    if {r['path'] for r in chosen}!={r['path'] for r in oracle}:raise ValueError('D111_MISSING_SOURCE')
    entries={r['path']:r for r in raw['coverage']}
    rows=[]
    for row in oracle:
        actual=sorted({r['rule_id'] for r in raw['observations'] if r['source']['path']==row['path']})
        layer=('original109' if not row['path'].startswith('d111/') else 'boundary26' if row['id'].startswith('D111-B')
               else 'CommonJS3' if row['id'].startswith('D111-C') else 'authored48')
        rows.append({'id':row['id'],'path':row['path'],'expected':row['expected_rules'],'actual':actual,
                     'ok':actual==row['expected_rules'] and entries[row['path']]['state'] in ('complete','partial'),
                     'source_sha256':entries[row['path']]['sha256'],'layer':layer})
    return rows


def complete_layer(rows,layer,expected_count):
    chosen=[r for r in rows if r['layer']==layer]
    return len(chosen)==expected_count and expected_count>0 and all(r['ok'] for r in chosen)
