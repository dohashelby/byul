"""Private source-instrument hook recipe for B66, no native engine import."""
from copy import deepcopy
from importlib.resources import files
from guard.models import sha256_hex
from . import worker_log_entry_observation as raw,worker_log_session,supply,initialization


def worker_log_entry_contract(template,*,directory):
    session=worker_log_session.worker_log_session_contract(template,directory=directory)
    assets=dict(session['assets'])
    assets['worker_log_entry_observation.py']=files(__package__).joinpath('worker_log_entry_observation.py').read_bytes()
    # Reuse exact already-mounted B31/base assets; never regenerate/replace an
    # old key, receipt or session to make an old recording match new inputs.
    dependencies={'cause':initialization.cause_sensor_source(),
        'legacy':initialization._resource('initialization_sensor.py'),'base':supply.lifecycle_base()}
    pins={'cause':raw.CAUSE_SHA256,'legacy':raw.LEGACY_SHA256,'base':raw.BASE_SHA256}
    if (any(sha256_hex(dependencies[k])!=pin for k,pin in pins.items())
            or session['asset_sha256']['worker_log_session_observation.py']!=raw.SESSION_SHA256):
        raise ValueError('SGLANG_WORKER_LOG_ENTRY_DEPENDENCY_CHANGED')
    return {'schema':'guard-sglang-worker-log-entry-contract/1','template':deepcopy(template),
        'approved_private_parent_directory':directory,'directory_prefix_sha256':sha256_hex(directory.encode()),
        'directory_for_context_must_provision_within_selected_mount':True,
        'assets':assets,'asset_sha256':{k:sha256_hex(v) for k,v in assets.items()},'existing_dependency_sha256':pins,
        'entry':'attach_worker_log_entry','actual_existing_cause_observer_required':True,
        'asset_entry':'attach_worker_log_entry_from_assets',
        'asset_entry_dependencies':{name:sha256_hex(value) for name,value in session['assets'].items()},
        'asset_entry_call':'Use only the three existing session dependency assets, existing cause/base/source/key and trusted IO/context/directory/status callbacks; no dependency module assembly by the launcher is needed.',
        'call_time':'Immediately after B31 source-qualified private install, before scheduler import; fresh for interpreter exec',
        'callback_time':'After existing instrument qualifies/executes scheduler, before its actual worker entry',
        'instance_only_not_common_class_or_registry':True,'native_logging_or_control_authorized':False,
        'whole_scope_complete':False}
