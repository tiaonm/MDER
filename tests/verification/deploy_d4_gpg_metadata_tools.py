"""Deploy only the three quiescent metadata-continuation source originals."""
import argparse, base64, hashlib, json
from pathlib import Path
from d4_remote import run_python

PINS = {
    'finalize_first_metadata.py': '4a6ea7d957a8aa1af370332fd952611c1ed59874765bb48c1e47a388b9dc98a9',
    'start_second_after_finalize.py': '662a62f976f6fbeef3688a1890f4f65cb71f4e6b4b041872cc1c54fd4deb5459',
    'finish_first.py': '66754332cf13ba443b84943fd758a6ec603d4a3c405e32b873016d000858ec4a',
}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--execute', action='store_true'); args = parser.parse_args()
    if not args.execute:
        print(json.dumps({'prepared_only': True, 'task_io': 0})); return 0
    inputs = {}
    for name, digest in PINS.items():
        path = Path(__file__).parent/'d4_gpg_operations'/name
        assert not path.is_symlink()
        raw = path.read_bytes(); assert hashlib.sha256(raw).hexdigest() == digest
        inputs[name] = base64.b64encode(raw).decode('ascii')
    source = r'''
from pathlib import Path
import base64,hashlib,json,os
root=Path('/srv/quality-platform-d4-6a76cca0b89a')
assert json.loads((root/'owner.json').read_bytes())['session']=='6a76cca0b89a'
directory=root/'operator/gpg-operations-v1'
assert not any(p.is_symlink() for p in (directory,*directory.parents)) and directory.is_dir()
payloads=PAYLOADS_VALUE;pins=PINS_VALUE
for name,digest in pins.items():
 path=directory/name;assert not path.exists() and not path.is_symlink()
 raw=base64.b64decode(payloads[name],validate=True);assert hashlib.sha256(raw).hexdigest()==digest
for name,digest in pins.items():
 path=directory/name;raw=base64.b64decode(payloads[name],validate=True)
 with path.open('xb') as stream:
  os.fchmod(stream.fileno(),0o444);stream.write(raw);stream.flush();os.fsync(stream.fileno())
print(json.dumps({'deployed':pins,'resource_mutations':0,'business_actions':0}))
'''.replace('PAYLOADS_VALUE', repr(inputs)).replace('PINS_VALUE', repr(PINS))
    result = run_python(source, label='deploy-fixed-gpg-metadata-continuation-sources', timeout_seconds=30)
    output = {key: result[key] for key in ('exit_code', 'timed_out', 'diagnostics')}
    if result['exit_code'] == 0: output['result'] = json.loads(result['stdout'])
    print(json.dumps(output, ensure_ascii=False)); return 0 if result['exit_code'] == 0 else 1

if __name__ == '__main__': raise SystemExit(main())
