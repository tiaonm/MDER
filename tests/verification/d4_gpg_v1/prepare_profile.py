"""Prepare fresh gpg-v1 identities/settings only; inert without --execute."""
import argparse,json
from types import SimpleNamespace
try:
    from . import gpg_binding as b
    from .prepare_d4_profile import prepare
except ImportError:
    import gpg_binding as b
    from prepare_d4_profile import prepare


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--execute',action='store_true');a=p.parse_args(argv)
    if not a.execute:print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'project_executions':0}));return 0
    b.approved();b.prepared_inputs()
    prepare(SimpleNamespace(root=str(b.ROOT),profile_revision=b.REVISION,
        platform_root=str(b.ROOT/'releases'/('platform-'+b.VERSION)),
        baseline_path=str(b.ROOT/'baselines'/('platform-'+b.VERSION+'.json')),
        execution_baseline_sha256=b.BASELINE,registry_path=str(b.NEW_REGISTRY)))
    return 0


if __name__=='__main__':raise SystemExit(main())
