"""One actual public marker file lifecycle in a fresh explicitly named trial dir.

No credential values, environment variables, remote objects or issuer actions.
Existing copy inventory/action contracts are reused without changing their truth
ceilings. Local file membership/deletion is not credential disposal/enforcement.
"""
from pathlib import Path
import os
import time
from uuid import uuid4

from guard.executors import credential_copy_contract as contract
from guard.models import canonical_json, sha256_hex, utcnow
from tools.sglang_reuse_c_copy_inventory import review_lifecycle_originals
from tools.sglang_reuse_c_deployment_inputs import _scope

PUBLIC_MARKER = b'BYUL ENVIRONMENT S SYNTHETIC COPY MARKER\n'
PUBLIC_MARKER_NAME = 'owned-lab-copy-marker.txt'


def _identity(info):
    return [info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns]


def _write(path, raw):
    descriptor = os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(descriptor,'wb') as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def run_trial(*, env, inventory, values, trial_dir):
    """Create/read/delete only a new fixed public marker, never an input copy."""
    _scope(env)
    contract.validate_inventory(inventory,expected_policy_sha256=values['copy_policy_sha256'])
    start,end = contract.normalize_policy(values)
    decisions = {'copy_treatments':values.get('copy_treatments'),
                 'copy_max_record_delay_ms':values['copy_max_record_delay_ms']}
    contract.validate_declared_policy(decisions)
    source_sha256 = sha256_hex(Path(__file__).read_bytes())
    if (len(inventory['copies']) != 1 or contract.treatments(inventory) != values.get('copy_treatments')
            or sha256_hex(canonical_json(decisions)) != values['copy_policy_sha256']
            or sha256_hex(canonical_json(inventory)) != values['copy_inventory_sha256']
            or values['copy_record_source_sha256'] != source_sha256
            or values['copy_environment_sha256'] != env.ref().sha256):
        raise ValueError('C_SYNTHETIC_COPY_EXACT_POLICY_REQUIRED')
    copy, = inventory['copies']
    if (copy['location_kind'] != 'FILE' or copy['required_action'] != 'delete'
            or copy['retention_exception'] is not None or not start<=utcnow()<=end
            or utcnow()>contract.stamp(copy['deadline_at'])):
        raise ValueError('C_SYNTHETIC_COPY_PUBLIC_FILE_DELETE_ONLY')
    directory = Path(trial_dir).absolute()
    start_epoch_ns,start_monotonic_ns=time.time_ns(),time.monotonic_ns()
    if not directory.parent.is_dir() or any(p.is_symlink() for p in (directory,*directory.parents)):
        raise ValueError('C_SYNTHETIC_COPY_FRESH_DIRECTORY_REQUIRED')
    directory.mkdir(mode=0o700)  # No existing directory or file may be reused.
    path = directory/PUBLIC_MARKER_NAME
    _write(path,PUBLIC_MARKER)
    before = path.lstat()
    if path.is_symlink() or path.read_bytes()!=PUBLIC_MARKER or _identity(path.lstat())!=_identity(before):
        raise ValueError('C_SYNTHETIC_COPY_ORIGINAL_CHANGED')
    common = {k:copy[k] for k in ('copy_id','generation','location_id','recipient_id')}
    trial_scope={k:values[k] for k in ('copy_environment_sha256','copy_target_sha256',
        'copy_record_session','copy_inventory_sha256','copy_policy_sha256')}
    trial_scope_sha256=sha256_hex(canonical_json(trial_scope))
    def action(kind):
        return {'schema':'guard-owned-copy-action/1','operation_id':uuid4().hex,**common,
                'at':utcnow().isoformat(),'action':kind,'outcome':'completed'}
    created = action('create')
    # Verify the exact new file immediately before the sole deletion.
    if _identity(path.lstat())!=_identity(before) or path.read_bytes()!=PUBLIC_MARKER:
        raise ValueError('C_SYNTHETIC_COPY_ORIGINAL_CHANGED')
    if not start<=utcnow()<=end or utcnow()>contract.stamp(copy['deadline_at']):
        raise ValueError('C_SYNTHETIC_COPY_WINDOW_EXPIRED')
    path.unlink()
    if path.exists() or path.is_symlink():
        raise ValueError('C_SYNTHETIC_COPY_DELETE_UNCONFIRMED')
    deleted = action('delete')
    absence = {'schema':'guard-public-marker-absence/1',**common,
        'trial_scope_sha256':trial_scope_sha256,
        'directory_sha256':sha256_hex(str(directory).encode()),'relative_fixture_path':PUBLIC_MARKER_NAME,
        'public_marker_sha256':sha256_hex(PUBLIC_MARKER),'source_sha256':source_sha256,
        'absent':True,'observed_at':utcnow().isoformat(),'observed_monotonic_ns':time.monotonic_ns()}
    absence_raw=canonical_json(absence)
    boot_sha=None
    if os.name=='posix':
        try:
            boot=Path('/proc/sys/kernel/random/boot_id').read_bytes()
            if 0<len(boot)<=128:boot_sha=sha256_hex(boot)
        except OSError:
            pass
    captures = [canonical_json(created),canonical_json(deleted)]
    review = review_lifecycle_originals(inventory,values,captures)
    witness = {'schema':'guard-public-synthetic-copy-local-witness/1',
        'copy_id':copy['copy_id'],'generation':copy['generation'],
        'source_sha256':source_sha256,'trial_directory':str(directory),
        'declared_trial_scope':trial_scope,'trial_scope_sha256':trial_scope_sha256,
        'relative_fixture_path':PUBLIC_MARKER_NAME,
        'public_marker_sha256':sha256_hex(PUBLIC_MARKER),'file_identity_before_delete':_identity(before),
        'absence_original_sha256':sha256_hex(absence_raw),
        'source_clock':{'pid':os.getpid(),'uid':os.getuid() if hasattr(os,'getuid') else None,
            'boot_id_sha256':boot_sha,'start_epoch_ns':start_epoch_ns,'end_epoch_ns':time.time_ns(),
            'start_monotonic_ns':start_monotonic_ns,'end_monotonic_ns':time.monotonic_ns(),
            'clock_reference_error_ns':None},
        'actual_local_marker_membership_observed':True,'actual_local_marker_delete_observed':True,
        'credential_value_used':False,'credential_treatment_verified':False,'reuse_enforcer_verified':False,
        'producer_authenticated':False,'target_binding_verified':False,'whole_scope_complete':False,'original_review':review}
    for name,raw in [('inventory.json',canonical_json(inventory)),('create-action.json',captures[0]),
                     ('delete-action.json',captures[1]),('absence.json',absence_raw),('witness.json',canonical_json(witness))]:
        _write(directory/name,raw)
    return witness
