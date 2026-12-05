"""Argument preparation + exact function excerpt/stdlib calibration, not engine."""
import argparse
import contextlib
from copy import deepcopy
import io
import json
import sys
import pytest
from guard.models import canonical_json,sha256_hex
from guard_sglang.native_b import startup_inputs as prep

ARGS=['--model-path','/models/approved-qwen','--tp-size','1','--api-key','EXAMPLE-private-never-output']


def prepare(version='0.5.23',arguments=None):
    return prep.prepare_startup_trial_inputs(version,ARGS if arguments is None else arguments,
        **{key:sha256_hex(key.encode()) for key in prep.BINDINGS})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_three_cases_keep_normal_arguments_private_and_only_append_benign_configuration_delta(version):
    original=deepcopy(ARGS);value=prepare(version)
    assert prep.startup_trial_arguments(value,'normal_start',ARGS)==ARGS
    failure=prep.startup_trial_arguments(value,'configuration_parse_rejection',ARGS)
    assert failure[:-1]==ARGS and failure[-1]==prep.REJECTION_ARGUMENT
    assert value['configuration_rejection_arguments_sha256']==sha256_hex(canonical_json(failure))
    assert ARGS==original and 'EXAMPLE-private-never-output' not in json.dumps(value)
    assert [case['case'] for case in value['cases']]==list(prep.CASES)
    assert value['model_revision']=='66285546d2b821cf421d4f5eb2576359d3770cd3'
    assert not value['execution_authorized'] and not value['installed_support_verified'] and not value['whole_check_verified']
    with pytest.raises(ValueError,match='APPROVED_CALLBACK_REQUIRED'):
        prep.startup_trial_arguments(value,'approved_normal_stop',ARGS)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_exact_prepare_server_args_excerpt_rejects_trial_before_engine_creation_without_engine_import(version):
    source=prep.source_candidates(version);text=source['prepare_function_source'];calls=[]
    assert sha256_hex(text.encode())==source['prepare_function_sha256']
    class OwnServerArgs:
        @staticmethod
        def add_cli_args(parser):
            # Own minimum argparse registration fixture only; actual SGLang
            # registry and active plugin option preflight remain field inputs.
            parser.add_argument('--model-path',required=True)
            parser.add_argument('--tp-size',type=int)
            parser.add_argument('--api-key')
        @staticmethod
        def from_cli_args(value):calls.append('engine_configuration_created');raise AssertionError
    namespace={'ServerArgs':OwnServerArgs,'argparse':argparse}
    before={name for name in sys.modules if name=='sglang' or name.startswith('sglang.') or name in ('torch','vllm')}
    exec(compile(text,'EXAMPLE-fixed-source-prepare_server_args','exec',dont_inherit=True,optimize=0),namespace)
    stream=io.StringIO();args=prep.startup_trial_arguments(prepare(version),'configuration_parse_rejection',ARGS)
    with contextlib.redirect_stderr(stream),pytest.raises(SystemExit) as got:
        namespace['prepare_server_args'](args)
    assert type(got.value) is SystemExit and got.value.code==2 and not calls
    assert prep.REJECTION_ARGUMENT in stream.getvalue() and 'EXAMPLE-private-never-output' not in stream.getvalue()
    assert before=={name for name in sys.modules if name=='sglang' or name.startswith('sglang.') or name in ('torch','vllm')}


@pytest.mark.parametrize('bad',[[],{},[True],[''],['--'],['--x\0bad'],['x'*4097],['x'*4096]*17,
    [prep.REJECTION_OPTION],[prep.REJECTION_ARGUMENT]])
def test_missing_ambiguous_or_preexisting_trial_arguments_not_substituted(bad):
    with pytest.raises(ValueError):prepare(arguments=bad)


@pytest.mark.parametrize('damage',['version','binding','normal-hash','source','revision','extra','case','different-args'])
def test_trial_bound_to_original_version_plan_source_policy_and_arguments(damage):
    value=prepare();args=ARGS;case='configuration_parse_rejection'
    if damage=='version':value['version']='0.5.22'
    elif damage=='binding':value['attempt_sha256']='bad'
    elif damage=='normal-hash':value['normal_arguments_sha256']='0'*64
    elif damage=='source':value['required_installed_sources']={}
    elif damage=='revision':value['model_revision']='0'*40
    elif damage=='extra':value['authorization']=True
    elif damage=='case':case=[]
    else:args=ARGS+['--changed']
    with pytest.raises(ValueError):prep.startup_trial_arguments(value,case,args)
