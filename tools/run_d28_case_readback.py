"""GET-only verification of Stage 6 case evidence and durable review history."""
import argparse
import json
from pathlib import Path

from product_console.__main__ import ConsoleLifecycle
from tools.run_d28_acceptance import Acceptance, ROOT, require, sha


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--folder', type=Path, required=True)
    parser.add_argument('--label', choices=('before-restart', 'after-restart'), required=True)
    args = parser.parse_args()
    acceptance = Acceptance(args.folder)
    label = 'case-readback/' + args.label
    acceptance.handshake(ConsoleLifecycle(ROOT), label)
    created = json.loads((acceptance.folder/'calibrations/result.json').read_bytes())['items']
    checked = []
    for dataset in created:
        report = json.loads((acceptance.folder/'calibrations'/dataset['dataset_id']/'evaluation.json').read_bytes())
        detail, _ = acceptance.get('projects/' + report['snapshot_id'])
        snapshot = detail['snapshot']
        for item in report['cases']:
            case = item['case']
            prefix = 'calibration/evaluations/' + report['id'] + '/cases/' + case['id']
            value, raw = acceptance.get(prefix)
            acceptance.save(label + '/cases/' + case['id'] + '.json', raw)
            source = value['source']
            entry = next(row for row in snapshot['files'] if row['path'] == case['path'])
            require(value['evaluation_id'] == report['id'] and value['snapshot_id'] == snapshot['id']
                    and value['case'] == case and source['sha256'] == entry['sha256'], 'CASE_EXACT_BINDING')
            downloaded = acceptance.http('/api/security/v1/' + prefix + '/source')
            require(sha(downloaded) == source['sha256'] and len(downloaded) == entry['bytes'], 'CASE_DOWNLOAD_BYTES')
            lines = downloaded.decode('utf-8', errors='replace').splitlines()
            expected = '\n'.join(lines[source['start_line']-1:source['end_line']])[:8000]
            require(source['text'] == expected and source['end_line']-source['start_line'] < 120, 'CASE_CONTEXT')
            checked.append({'case_id': case['id'], 'classification': item['classification'], 'source_sha256': sha(downloaded)})
    first = created[0]
    prefix = 'calibration/evaluations/' + first['evaluation_id'] + '/cases/'
    missing = 'unknown-case'
    acceptance.get(prefix + missing, expected=404)
    acceptance.get('calibration/evaluations/ev-'+'0'*32+'/cases/'+missing, expected=404)
    acceptance.get(prefix + report['cases'][0]['case']['id'] + '?unexpected=1', expected=400)
    existing = 'calibration/evaluations/' + report['id'] + '/cases/' + report['cases'][0]['case']['id']
    acceptance.get(existing, expected=401, authenticate=False)
    acceptance.get(existing, expected=403, cross_site=True)
    seed = json.loads((acceptance.folder/'api/result.json').read_bytes())
    review_path = 'projects/' + seed['review_source'] + '/findings/' + seed['issue_id'] + '/reviews'
    history, raw = acceptance.get(review_path)
    acceptance.save(label + '/review-history.json', raw)
    require(sorted(row['revision'] for row in history['items']) == [1,2,3,4], 'ALL_FOUR_REVISIONS')
    require(all(row['origin'] == 'automated_acceptance' for row in history['items']), 'CALIBRATION_ORIGIN')
    if args.label == 'after-restart':
        before = json.loads((acceptance.folder/'case-readback/before-restart/review-history.json').read_bytes())
        require(history == before, 'RESTART_REVIEW_HISTORY_CHANGED')
    acceptance.save(label + '/result.json', {'schema':'d28-case-readback/v1', 'passed':True,
        'checked_cases':checked, 'negative_http_checks':5, 'review_revisions':4, 'engine_tasks_started':0,
        'review_history_equal_after_restart': args.label == 'after-restart'})
    print(json.dumps({'passed':True,'cases':len(checked),'negative_http_checks':5,'review_revisions':4,'label':args.label}))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
