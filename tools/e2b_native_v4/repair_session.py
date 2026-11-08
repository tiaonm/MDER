"""D103 repair: bounded complete publication and exact container absence proof."""
from .resource_transport_v2 import DockerSession
from .driver import OverlayPolicy, memory_gate
from .common import write
import json
class CheckedSession(DockerSession):
    def __init__(self, run, spec, ledger, save):
        super().__init__(run, spec, ledger, save)
        self.policy = OverlayPolicy(spec['docker_executable'], spec['owner'])

    def run_case(self, case, inputs, bootstrap_sha, *, seconds, cancel_bytes=None, fault=None):
        memory_gate(self.run / ('memory-before-' + case + '.json'))
        result = super().run_case(case, inputs, bootstrap_sha, seconds=seconds,
                                  cancel_bytes=cancel_bytes, fault=fault)
        if result['removed']:
            cid = result['container_id']
            argv = list(self.policy.prefix) + ['container', 'inspect', cid]
            self.ledger.reserve(case + '-absent', 'docker', argv, cleanup=True)
            receipt = self.transport.execute(case + '-absent', argv, timeout=5,
                                            memory=None, active=None, native_total=None)
            stdout = (self.run / 'processes' / (case + '-absent') / 'stdout.bin').read_bytes()
            stderr = (self.run / 'processes' / (case + '-absent') / 'stderr.bin').read_bytes()
            ok = (receipt['exit_code'] == 1 and receipt['root_exited'] and receipt['tree_empty']
                  and receipt['handles_closed'] and receipt['stop_reason'] is None
                  and json.loads(stdout) == [] and cid.encode('ascii') in stderr
                  and b'No such container' in stderr)
            result['original_CID_absent'] = ok
            if not ok:
                result.update(status='failed', cleanup_unknown=True)
            write(self.run / 'native' / case / 'absence-receipt.json', receipt)
        write(self.run / 'native' / case / 'observation-verified.json', result)
        return result
