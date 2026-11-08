"""New v2 profile, delegates unchanged Python-entrypoint isolation guards."""
from tools.run_d46_offline_a1 import arguments as old_arguments,inspect as old_inspect
from .common import require

def runtime_profile(profile,run_id,binding_sha):
    require(profile['id']=='security-offline-rule-validation/v2','V2_PROFILE_ONLY')
    require(profile['entrypoint']=='python3' and profile['environment']['PYTHONDONTWRITEBYTECODE']=='1','V2_ENTRYPOINT')
    return {**profile,'entry_arguments':['-B','/src/inside.py','--execute','--lock=/src/lock.json','--run-id='+run_id,'--binding-sha256='+binding_sha]}

def arguments(req,directory,profile,image):
    require(req['labels']['security.profile']=='security-offline-rule-validation/v2','V2_LABEL')
    return old_arguments(req,directory,profile,image)

def inspect(cli,identity,req,directory,profile,image_ids,image):
    require(req['labels']['security.profile']=='security-offline-rule-validation/v2','V2_LABEL')
    # Real native observations are passed through unchanged. The old guard
    # already binds all argv, Python entrypoint, labels, mounts and limits.
    return old_inspect(cli,identity,req,directory,profile,image_ids,image)
