"""Metadata preparation only; no cloud or engine execution."""
from copy import deepcopy
import json

import pytest

from guard.models import canonical_json
from tests.test_sglang_record_consumers import sglang_inputs
from tools.sglang_campaign import main, startup_target


def inputs(version):
    env,target=sglang_inputs(version)
    env.runtime.gpu_count=1
    env.runtime.tp_size=env.runtime.pp_size=env.runtime.dp_size=1
    env=env.seal()
    target['environment_ref']=env.ref().model_dump(mode='json')
    target['lab']=False
    return env,target


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_cli_prepares_exact_lab_clone_without_overwriting_source_or_output(tmp_path,capsys,version):
    env,target=inputs(version)
    ep,tp,op=(tmp_path/n for n in ('env.json','ordinary.json','startup.json'))
    ep.write_bytes(canonical_json(env.to_dict()));tp.write_bytes(canonical_json(target))
    source=tp.read_bytes()
    args=['startup-target','--environment',str(ep),'--target',str(tp),'--out',str(op)]
    assert main(args)==0
    value=json.loads(op.read_bytes());receipt=json.loads(capsys.readouterr().out)
    assert value=={**target,'lab':True} and tp.read_bytes()==source
    assert receipt['runtime_qualified'] is receipt['gpu_execution'] is receipt['workloads_mutated'] is False
    first=op.read_bytes()
    with pytest.raises(SystemExit,match='OUTPUT_EXISTS'):main(args)
    assert op.read_bytes()==first


@pytest.mark.parametrize('fault',['lab','foreign-env','cpu','parallel','unsealed-env'])
def test_unbound_or_outside_startup_profile_does_not_generate_target(fault):
    env,target=inputs('0.5.23');original=deepcopy(target)
    if fault=='lab':target['lab']=True
    if fault=='foreign-env':target['environment_ref']['sha256']='0'*64
    if fault=='cpu':env.runtime.gpu_count=0
    if fault=='parallel':env.runtime.tp_size=2
    if fault=='unsealed-env':env.runtime.driver='EXAMPLE-tampered-driver'
    with pytest.raises(ValueError):startup_target(env,target)
    if fault in {'cpu','parallel'}:assert target==original
