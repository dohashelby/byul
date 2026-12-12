"""Prepare a read-only process metadata agent for an already approved PID."""
from pathlib import Path
from guard.models import canonical_json,sha256_hex
from .trial_scope import _scope
from .platform_probe import _paths


def prepare_platform_probe(*,env,pid,start_ticks,uid,device_paths,channel_paths,mount_roots,environment_names,decision_sha256):
    _scope(env)
    if (any(type(x) is not int or x<=0 for x in (pid,start_ticks)) or type(uid) is not int or uid<0
            or type(decision_sha256) is not str or len(decision_sha256)!=64 or any(c not in '0123456789abcdef' for c in decision_sha256)):
        raise ValueError('SGLANG_PLATFORM_APPROVED_PROCESS_INPUT_REQUIRED')
    _paths(device_paths);_paths(channel_paths);_paths(mount_roots)
    parameters={'pid':pid,'expected_start_ticks':start_ticks,'expected_uid':uid,'device_paths':device_paths,
        'channel_paths':channel_paths,'mount_roots':mount_roots,'environment_names':environment_names}
    raw=Path(__file__).with_name('platform_probe.py').read_bytes();data=canonical_json(parameters)
    assets={'sglang-platform-probe.py':raw,'sglang-platform-inputs.json':data}
    return assets,{'schema':'guard-sglang-owned-platform-probe-preparation/1','environment_ref':env.ref().model_dump(mode='json'),
        'decision_sha256':decision_sha256,'assets':{k:{'sha256':sha256_hex(v),'bytes':len(v)} for k,v in assets.items()},
        'entrypoint':'read_owned_process(**parameters), in existing owned namespace; returned metadata only',
        'target_process_modified':False,'network_operation':False,'device_opened':False,
        'requires_actual_binding':['approved node/container and real PID/start/cgroup','source/PLAN/attempt/clock','actual policy and access/control effect originals']}
