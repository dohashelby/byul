"""Explicit same-scope normal/configuration-rejection/normal-stop inputs.

No command execution or engine imports. The actual selected launch/controller,
installed parser/plugin preflight, raw log/exit capture and original component
policy remain Main-owned. CLI rejection is not a scheduler-worker failure.
"""
from importlib.resources import files
import json
from guard.models import canonical_json,sha256_hex
from .artifact_observation import digest

CATALOG_SHA256='682d7330be9dec98abe4ea30bfa307d59264785e52115cfea983ba6668e3ba55'
MODEL='Qwen/Qwen2.5-VL-3B-Instruct'
REVISION='66285546d2b821cf421d4f5eb2576359d3770cd3'
REJECTION_OPTION='--guard-sglang-owned-configuration-rejection'
REJECTION_ARGUMENT=REJECTION_OPTION+'=1'
CASES=('normal_start','configuration_parse_rejection','approved_normal_stop')
BINDINGS=('environment_sha256','target_sha256','binding_sha256','attempt_sha256','policy_sha256','normal_launch_plan_sha256')


def source_candidates(version):
    raw=files(__package__).joinpath('assets/startup_cli_sources_v1.json').read_bytes()
    if sha256_hex(raw)!=CATALOG_SHA256:raise ValueError('SGLANG_STARTUP_INPUT_CATALOG_CHANGED')
    value=json.loads(raw)
    if type(version) is not str:raise ValueError('SGLANG_STARTUP_INPUT_VERSION_UNSUPPORTED')
    matches=[entry for entry in value['releases'] if entry['version']==version]
    if value['schema']!='guard-sglang-startup-cli-source-candidates/1' or len(matches)!=1:
        raise ValueError('SGLANG_STARTUP_INPUT_VERSION_UNSUPPORTED')
    return matches[0]


def _arguments(value):
    if (type(value) not in (list,tuple) or not 1<=len(value)<=256
            or any(type(item) is not str or not 0<len(item)<=4096 or '\0' in item for item in value)
            or any(item=='--' or item==REJECTION_OPTION or item.startswith(REJECTION_OPTION+'=') for item in value)
            or sum(len(item.encode('utf-8')) for item in value)>65536):
        raise ValueError('SGLANG_STARTUP_NORMAL_ARGUMENTS_UNVERIFIED')
    return list(value)


def prepare_startup_trial_inputs(version,normal_arguments,*,environment_sha256,target_sha256,binding_sha256,
        attempt_sha256,policy_sha256,normal_launch_plan_sha256):
    release=source_candidates(version);arguments=_arguments(normal_arguments)
    bindings=dict(zip(BINDINGS,(environment_sha256,target_sha256,binding_sha256,attempt_sha256,policy_sha256,normal_launch_plan_sha256)))
    if any(not digest(value) for value in bindings.values()):raise ValueError('SGLANG_STARTUP_TRIAL_BINDINGS_UNVERIFIED')
    return {'schema':'guard-sglang-startup-trial-inputs/1','version':version,**bindings,'model':MODEL,'model_revision':REVISION,
        'normal_arguments_sha256':sha256_hex(canonical_json(arguments)),
        'configuration_rejection_arguments_sha256':sha256_hex(canonical_json(arguments+[REJECTION_ARGUMENT])),
        'source_catalog_sha256':CATALOG_SHA256,'source_commit_claim':release['source_commit'],
        'required_installed_sources':release['sources'],
        'cases':[
            {'case':'normal_start','action':'release_existing_approved_normal_start','arguments_changed':False,
                'required_originals':['actual source/process generation and native startup stage originals',
                    'independent current state/readiness originals','approved normal inference control original']},
            {'case':'configuration_parse_rejection','action':'release_existing_approved_owned_configuration_trial',
                'arguments_delta':[REJECTION_ARGUMENT],'scope':'parent CLI configuration rejection, never worker/model/GPU failure',
                'expected_exit_status_candidate':2,'required_originals':['independent observer ARM before selected trial release',
                    'actual installed launch/parser and active plugin option preflight',
                    'protected actual stderr/error origin and parent exit-status receipt',
                    'independent pidfd interval and retained journal, including missing worker stages']},
            {'case':'approved_normal_stop','action':'existing_separately_approved_shutdown_callback','new_command_provided':False,
                'required_originals':['B38 separate late termination session installed before engine import',
                    'B39/B41 first-pidfd ARM and same-generation fresh gate evidence before control',
                    'actual source dispatch/handler/release intervals, independent exit and original logs/cleanup observations']}
        ],'requires':['Main selects independently approved normal arguments from the sealed current SGLang ENV/PLAN; hashes are not approval.',
            'Do not invoke configuration trial unless exact installed source candidates match and the rejection option is absent from actual active parser/plugin options.',
            'Preserve model/revision/TP1/strict policy and all normal arguments. The separate owned configuration trial changes only the appended benign option.',
            'Use existing Main selected source-pinned startup release and approved normal-stop control, no new signal/injector/permission executor.',
            'No worker-stage/error/GPU conclusion from parent argparse exit. Missing error/worker/component policy evidence remains missing.'],
        'input_kind':'EXAMPLE','execution_authorized':False,'installed_support_verified':False,'whole_check_verified':False}


def startup_trial_arguments(preparation,case,normal_arguments):
    """Return private in-memory argument values only to Main's existing launcher.

    Never archive this return value: the original normal arguments may contain
    secrets. The public preparation contains only hashes and the benign delta.
    """
    if type(preparation) is not dict or type(case) is not str or case not in CASES:
        raise ValueError('SGLANG_STARTUP_TRIAL_SELECTION_UNVERIFIED')
    try:
        rebuilt=prepare_startup_trial_inputs(preparation['version'],normal_arguments,**{k:preparation[k] for k in BINDINGS})
        if canonical_json(rebuilt)!=canonical_json(preparation):raise ValueError
    except (KeyError,TypeError,ValueError):raise ValueError('SGLANG_STARTUP_TRIAL_SELECTION_UNVERIFIED') from None
    if case=='approved_normal_stop':raise ValueError('SGLANG_STARTUP_EXISTING_APPROVED_CALLBACK_REQUIRED')
    arguments=_arguments(normal_arguments)
    return arguments+[REJECTION_ARGUMENT] if case=='configuration_parse_rejection' else arguments
