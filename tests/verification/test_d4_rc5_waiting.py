# 工程路径随目录迁移；项目根、历史原件及原判据保持原义。
"""External waiting and named frozen-file guards; no services or network."""
# 当前宿主源码采用统一布局映射；历史发布键与容器路径不改。
from workspace_layout import working_path
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(working_path(ROOT, 'verification')))
import check_d4_control_preflight as preflight
import run_d4_checks as checks


class Clock:
    def __init__(self):self.value=0
    def monotonic(self):return self.value
    def sleep(self,seconds):self.value+=seconds


class ExternalWaitingTests(unittest.TestCase):
    def verifier(self,clock,ready_at=None,unknown=False):
        class PendingError(Exception):
            code='TRUSTED_RESOLVED_RECEIPT_REQUIRED'
        verifier=checks.Verifier.__new__(checks.Verifier)
        verifier.registration={'project':{'startup':{'timeouts':{'run_seconds':10,'stop_seconds':15}}}}
        verifier.D2Error=PendingError
        def post(route,payload):
            self.assertEqual(payload,{'run_id':'fixed-original-run'})
            if route=='/commit':
                if ready_at is not None and clock.value>=ready_at:return {'original_commit':True}
                raise PendingError()
            self.assertEqual(route,'/report')
            return {'run':{'execution_state':'execution_unknown' if unknown else 'collecting'},'observation':None}
        verifier.post=post
        return verifier

    def test_real_pending_protocol_can_complete_after_the_old_30_second_grace(self):
        clock=Clock();verifier=self.verifier(clock,ready_at=130)
        with patch.object(checks.time,'monotonic',side_effect=clock.monotonic),patch.object(checks.time,'sleep',side_effect=clock.sleep):
            result=verifier.await_commit({'run_id':'fixed-original-run'})
        self.assertEqual(result,{'original_commit':True});self.assertEqual(clock.value,130)

    def test_permanent_pending_is_still_bounded_by_the_declared_external_window(self):
        clock=Clock();verifier=self.verifier(clock)
        with patch.object(checks.time,'monotonic',side_effect=clock.monotonic),patch.object(checks.time,'sleep',side_effect=clock.sleep):
            with self.assertRaisesRegex(checks.AcceptanceError,'BOUNDED_WAIT_EXPIRED'):
                verifier.await_commit({'run_id':'fixed-original-run'})
        self.assertEqual(clock.value,10+15+180)

    def test_original_unknown_retains_responsibility_without_waiting_or_retrying(self):
        clock=Clock();verifier=self.verifier(clock,unknown=True)
        with patch.object(checks.time,'monotonic',side_effect=clock.monotonic),patch.object(checks.time,'sleep',side_effect=clock.sleep):
            with self.assertRaisesRegex(checks.AcceptanceError,'UNKNOWN_RESPONSIBILITY_RETAINED'):
                verifier.await_commit({'run_id':'fixed-original-run'})
        self.assertEqual(clock.value,0)

    def test_actual_rc5_bootstrap_checks_all_46_frozen_files(self):
        result=preflight.bootstrap_release(ROOT/'releases/platform-0.4.0rc5',ROOT/'runtime/d4/baselines/platform-0.4.0rc5.json',
            version='0.4.0rc5',expected_sha256='693d28f0584d76791b518d0632a72aadf33074328d8ae955a560140703054b1e')
        self.assertEqual(result['platform_files_checked'],46)

    def test_customer_check_name_uses_the_selected_file_count_before_any_requests(self):
        class Captured(Exception):pass
        for version,count in (('0.4.0rc1',42),('0.4.0rc4',45),('0.4.0rc5',46)):
            instance=preflight.Preflight.__new__(preflight.Preflight);instance.version=version;names=[]
            def capture(name,_function):names.append(name);raise Captured()
            instance.check=capture
            with self.assertRaises(Captured):instance.execute()
            self.assertEqual(names,['frozen_'+version+'_complete_'+str(count)+'_file_set_matches_original_baseline_before_requests'])


if __name__=='__main__':unittest.main(verbosity=2)
