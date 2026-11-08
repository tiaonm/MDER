"""Prepare new ready registry/settings for the approved fixed GPG environment.

No daemon, installation, DB write, service switch, target or project execution.
Default performs no task I/O; --execute requires a real 30-check preflight and
the new immutable system dependency manifest, never an old-image fallback.
"""
import argparse,json
from pathlib import Path
from types import SimpleNamespace
try:
    from . import gpg_binding as b
    from .prepare_d4_environments import execute as prepare_environments
except ImportError:
    import gpg_binding as b
    from prepare_d4_environments import execute as prepare_environments

BUILDER='sdist-builds/20261022T175439Z-64132f3c/environment-baseline.json'
BUILDER_SHA='35d23067742f28d3024bea55595ebc68d69552caf90b252c52054b912a4bb231'
RECIPE_DIR='dependency-wheelhouse/20261022T174852Z-3027cc09'
RECIPE_SHAS={'inventree':'038ae68184793bbc41842eb7df4c4baa14b4eb3ffc4071a0ab97e5c896487372',
    'paperless':'30c352aec9ac48931f9885e5b6398fe7e078094b6772d008c1b61528143e020e'}
INVENTREE_INSPECT='operator-jobs/application-images-20261022T182531Z-c9a59897-inventree/application-image-inspect.json'
INVENTREE_INSPECT_SHA='e49f92a6e32cf0d86cf5484c48d383041ce12be2d87d37099be54e876bca9074'
WHEELS={'django-allauth':'205a71ef9d139bfa2dffe9b4012d4db9b8d1f0d8e220a6beccaff08b1da83420',
    'django-mailbox':'5c6fbb653b6791cde12574de50b837fe917ea2c407310c4e74e7800475288f35',
    'django-xforwardedfor-middleware':'27f60669feb1425d4c2a4c09cd7469bae3f2af65ff0b071fd0f154bb671594ae',
    'img2pdf':'856a2eaa989d39c853ea187e65a2eb10e3ba27fb08f9fc60ad8e671ddf65543c',
    'langdetect':'96f4cbefbe3482cae14fdce08ba4f6e7a6ae7893fd4178cce7c1736347ff8a88'}


def validate_preflight(value,settings_sha):
    b.require(value.get('schema')=='d4-control-preflight/v1' and value.get('platform_version')==b.VERSION
        and value.get('execution_baseline_sha256')==b.BASELINE and value.get('settings_sha256')==settings_sha
        and value.get('control_preflight_passed') is True and value.get('all_listed_checks_executed') is True
        and value.get('fatal_error') is None and len(value.get('checks',[]))==30
        and all(row.get('status')=='passed' for row in value['checks']),'GPG_REAL_COMPLETE_30_CHECK_PREFLIGHT_REQUIRED')


def execute(a):
    image=b.validate_image_input(a.gpg_image_input,a.gpg_image_input_sha256)
    b.read(b.ROOT/('profile-preparation.'+b.REVISION+'.json'))
    b.read(b.INPUT_BASELINE,expected=b.INPUT_BASELINE_SHA)
    b.read(b.READINESS_BASELINE,expected=b.READINESS_BASELINE_SHA)
    preflight=Path(a.preflight_result or '')
    b.require(preflight.name=='result.json' and preflight.parent.parent==b.ROOT/'control-preflight/rc7-gpg-v1'
        and type(a.preflight_result_sha256) is str and b.HEX.fullmatch(a.preflight_result_sha256),
        'GPG_FIXED_PREFLIGHT_REFERENCE_REQUIRED')
    control=b.ROOT/'control-secrets'/b.REVISION/'settings.json'
    validate_preflight(b.decode(b.read(preflight,expected=a.preflight_result_sha256)),b.sha(b.read(control)))
    b.read(b.ROOT/BUILDER,expected=BUILDER_SHA);b.read(b.ROOT/INVENTREE_INSPECT,expected=INVENTREE_INSPECT_SHA)
    recipes={ref:b.ROOT/RECIPE_DIR/(ref+'.expected-environment.json') for ref in RECIPE_SHAS}
    for ref,path in recipes.items():b.read(path,expected=RECIPE_SHAS[ref])
    prepare_environments(SimpleNamespace(root=b.ROOT,profile_revision=b.REVISION,execution_baseline_sha256=b.BASELINE,
        control_settings=control,output_root=b.ROOT/'environment-preparations/rc7-gpg-v1',builder_baseline=b.ROOT/BUILDER,
        inventree_image=b.INVENTREE_IMAGE,inventree_image_inspect=b.ROOT/INVENTREE_INSPECT,inventree_recipe=recipes['inventree'],
        paperless_image=image['image_digest'],paperless_image_inspect=Path(image['image_inspect']['path']),paperless_recipe=recipes['paperless'],
        wheel_sha=[name+'='+value for name,value in WHEELS.items()],suffix='ready-v1',
        gpg_image_input=Path(a.gpg_image_input),gpg_image_input_sha256=a.gpg_image_input_sha256))
    return 0


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--preflight-result');p.add_argument('--preflight-result-sha256')
    p.add_argument('--gpg-image-input');p.add_argument('--gpg-image-input-sha256');p.add_argument('--execute',action='store_true');a=p.parse_args(argv)
    if not a.execute:print(json.dumps({'prepared_only':True,'task_reads':0,'task_writes':0,'project_executions':0}));return 0
    return execute(a)


if __name__=='__main__':raise SystemExit(main())
