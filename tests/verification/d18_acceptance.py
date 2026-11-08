# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""Read back the real imported-source job and confirm its original resource is absent."""
from datetime import datetime, timezone
from hashlib import sha256
from io import BytesIO
import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from product_console import __version__
from product_console import imported_tests as it
from product_console import imported_test_runtime as runtime
from verification.d13_product_checks import Client, public_snapshot, native_snapshot, write_new
from tools.delivery_guard import scan_archive_bytes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['after', 'restart'])
    args = parser.parse_args()
    output = ROOT / 'runtime/d18/acceptance' / ('product-console-' + __version__)
    output.mkdir(parents=True, exist_ok=True)
    before = json.loads((ROOT / 'runtime/d18/acceptance/before.json').read_bytes())
    client = Client(readonly=True)
    server = client.bootstrap()
    checks = []
    def require(name, passed):
        checks.append({'name': name, 'passed': bool(passed)})
        if not passed:
            raise AssertionError(name)
    require('frozen_product_running', server['version'] == __version__)
    require('server_generation_changed', server['instance_id'] != before['server']['instance_id'])
    jobs = client.request('/api/imported-tests')['items']
    require('one_new_real_page_job', len(jobs) == 1)
    job = jobs[0]
    require('real_job_finished_with_current_results', job['status'] == 'completed' and job['summary'] == {'passed': 24, 'failed': 0, 'errors': 0, 'skipped': 0, 'total': 24})
    require('new_job_binds_plan_and_environment', job['import_id'] == it.IMPORT_ID and job['source_sha256'] == it.SOURCE_SHA and job['plan_revision'] == 2 and job['environment_revision'] == 2)
    folder = ROOT / 'runtime/d18/jobs' / job['id']
    binding = json.loads((folder / 'original/inputs/binding.json').read_bytes())
    worker = json.loads((folder / 'original/tests/worker-receipt.json').read_bytes())
    cleanup = json.loads((folder / 'original/tests/container-receipt.json').read_bytes())
    original = next(item for item in before['imports'] if item['id'] == it.IMPORT_ID)
    expected = {item['path']: item['sha256'] for item in original['files']}
    require('worker_processed_exact_imported_source_bytes', worker['source_before'] == worker['source_after'] == expected and len(expected) == 22)
    require('actual_new_application_origin', worker['cwd'] == '/tmp/project' and worker['application_origin'] == '/tmp/project/flaskr/__init__.py')
    require('actual_dependency_metadata_satisfies_declarations', worker['dependency_ready'] is True and {item['name'] for item in worker['dependencies']} == {'flask', 'pytest'} and all(item['satisfied'] is True for item in worker['dependencies']))
    require('actual_container_identity_and_children_exit', worker['uid'] == worker['gid'] == 65532 and worker['children_exit_confirmed'] is True and worker['error'] is None)
    require('actual_collection_and_test_exit', worker['collection']['exit_code'] == 0 and worker['test']['exit_code'] == 0)
    require('actual_cleanup_and_no_unknown_responsibility', cleanup['cleanup_state'] == 'cleaned' and cleanup['exit_confirmed'] is True and cleanup['removed'] is True and type(cleanup['actual_pid_after_exit']) is int and cleanup['actual_pid_after_exit'] == 0 and cleanup['responsibility_retained'] is False and cleanup['management_helper_unknown'] is False)
    cid = cleanup['container_id']
    require('full_original_resource_id_recorded', type(cid) is str and re.fullmatch('[0-9a-f]{64}', cid) is not None)
    # Independent later observation through the same local Docker API. This is
    # not presented as an independent operating-system or human review.
    listed = subprocess.run([str(runtime.DOCKER), '--host', runtime.DOCKER_HOST, 'container', 'ls', '--all', '--no-trunc', '--filter', 'id=' + cid, '--format', '{{.ID}}'],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=10,
        creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    (output / (args.action + '-absence.stdout.log')).write_bytes(listed.stdout)
    (output / (args.action + '-absence.stderr.log')).write_bytes(listed.stderr)
    require('original_container_absent_on_later_readback', listed.returncode == 0 and not listed.stdout.strip())
    initial = json.loads((folder / 'original/tests/container-created.json').read_bytes())
    host = initial['HostConfig']
    require('actual_isolation_limits', initial['Image'] == binding['image_id'] and host['ReadonlyRootfs'] is True and host['NetworkMode'] == 'none'
        and host['Privileged'] is False and host['Memory'] == 536870912 and host['PidsLimit'] == 64 and host['NanoCpus'] == 1000000000
        and not host['Binds'] and not host['PortBindings'] and host['CapDrop'] == ['ALL'] and 'no-new-privileges:true' in host['SecurityOpt'])
    require('original_source_and_execution_copy_preserved', all(sha256((ROOT / 'runtime/d15/imports' / it.IMPORT_ID / 'source' / name).read_bytes()).hexdigest() == digest
        and sha256((folder / 'original/source' / name).read_bytes()).hexdigest() == digest for name, digest in expected.items()))
    require('plan_and_environment_raw_bindings_match', sha256((ROOT / 'runtime/d17/planning' / it.IMPORT_ID / 'revision-000002.json').read_bytes()).hexdigest() == binding['plan_sha256']
        and sha256((ROOT / 'runtime/d16/environments' / it.IMPORT_ID / 'revision-000002.json').read_bytes()).hexdigest() == binding['environment_sha256'])
    report = client.request(job['report_url'], raw=True)
    logs = client.request(job['logs_url'], raw=True)
    xml = client.request(job['junit_url'], raw=True)
    package = client.request(job['package_url'], raw=True)
    require('actual_test_and_collection_logs_available', b'24 tests collected' in logs and b'24 passed' in logs)
    require('raw_junit_download_matches_original', xml == (folder / 'original/tests/junit.xml').read_bytes() and len(xml) > 0)
    require('current_report_identifies_this_run', job['id'].encode() in report and it.SOURCE_SHA.encode() in report)
    require('actual_customer_zip_passes_json_path_gate', scan_archive_bytes(package)['portability_passed'] is True)
    with zipfile.ZipFile(BytesIO(package)) as bundle:
        manifest = json.loads(bundle.read('manifest.json'))
        members = {item['path']: item for item in manifest['files']}
        require('complete_customer_members_and_hashes', set(bundle.namelist()) == set(members) | {'manifest.json'} and all(
            sha256(bundle.read(name)).hexdigest() == item['sha256'] and len(bundle.read(name)) == item['bytes'] for name, item in members.items()))
        require('customer_package_contains_current_originals_only', bundle.read('original/tests/junit.xml') == xml and bundle.read('report.md') == report
            and not any('/management/' in name or name.endswith('worker-receipt.json') or name.endswith('container-created.json') for name in bundle.namelist()))
    current_imports = client.request('/api/local-projects')['items']
    require('all_import_records_preserved', current_imports == before['imports'])
    plans = {item['id']: client.request('/api/project-planning/' + item['id']) for item in current_imports}
    environments = {item['id']: client.request('/api/project-environments/' + item['id']) for item in current_imports}
    require('all_profiles_plans_and_history_preserved', plans == before['planning'])
    # The current guidance now points to the new execution entry; the saved
    # D16 configurations and historical observations themselves remain intact.
    require('all_environment_configs_and_historical_checks_preserved', all(
        {key:value for key,value in state.items() if key != 'execution_reason'} ==
        {key:value for key,value in before['environments'][item].items() if key != 'execution_reason'} for item,state in environments.items()))
    require('old_public_objects_preserved', public_snapshot(client, None, set()) == before['public'])
    require('old_native_records_preserved', native_snapshot(client) == before['native'])
    require('old_fixed_test_jobs_preserved', client.request('/api/project-tests') == before['fixed_jobs'])
    require('durable_responsibility_is_cleared_by_actual_receipts', it.has_retained_responsibility(ROOT) is False)
    baseline = json.loads((ROOT / 'runtime/d18/baselines' / ('product-console-' + __version__ + '.json')).read_bytes())
    require('runtime_and_worker_match_complete_frozen_baseline', all(sha256((ROOT / name).read_bytes()).hexdigest() == digest for name,digest in baseline['files'].items()))
    if args.action == 'restart':
        prior = json.loads((output / 'result.json').read_bytes())
        require('restart_has_new_server_generation', server['instance_id'] != prior['server']['instance_id'])
        require('current_job_preserved_after_restart', jobs == prior['jobs'])
    value = {'schema':'d18-real-imported-acceptance/v1','passed':True,'checked_at':datetime.now(timezone.utc).isoformat(),
        'server':server,'checks':checks,'jobs':jobs,'container_id':cid,'target_test_runs':1,'junit_records':24,
        'package_sha256':sha256(package).hexdigest(),'package_members':len(members)+1,
        'cleanup_observation_scope':'Local Docker API and platform receipts; not independent host or human review.'}
    destination = output / ('restart-result.json' if args.action == 'restart' else 'result.json')
    write_new(destination,value)
    print(json.dumps({'passed':True,'checks':len(checks),'result':str(destination),'job_id':job['id']},ensure_ascii=False))


if __name__ == '__main__':
    main()
