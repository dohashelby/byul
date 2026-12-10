"""Finite owned buffer APIs; source candidates and EXAMPLE wiring only."""
from copy import deepcopy
from pathlib import Path
import sys,pytest
from guard.models import sha256_hex,canonical_json
from guard.adapters import vllm_lifecycle_sensor as immutable
from guard_sglang.native_a.sglang_reuse_a_factory import evidence_contract,executor_factory,recipe_files
from guard_sglang.native_a.sglang_reuse_a_buffer_trials import SglangReuseABufferTrialCollector
from guard_sglang.native_a.sglang_reuse_a_buffer_preparation import SglangReuseABufferInputPlan
from test_native_a_buffer_sensor import source
from test_native_a_buffer_preparation import args
from test_native_a_identity_collection import template


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_source_session_collection_and_executor_selection_are_explicit_and_lazy(version):
    originals,filenames,catalog,expected=source(version,'054')
    sites=evidence_contract('sglang_owned_buffer_sites',version,originals,filenames,
        catalog_original=catalog,code_digest=immutable.code_digest)
    assert sites==expected
    p,k=args(version);_,_,prepared=evidence_contract('sglang_owned_input_session',version,slot='req08')
    scope=deepcopy(p[2]);scope['identity_session_sha256']=prepared['private_files']['input-path-req08-key.json']['sha256']
    plan=SglangReuseABufferInputPlan(p[0],p[1],scope,prepared,**k)
    assets,receipt=evidence_contract('sglang_owned_buffer_session',plan.prepared,sites=sites,source_receipt_sha256='a'*64)
    capture=evidence_contract('sglang_owned_buffer_capture',receipt,plan.prepared,reader_template=template())
    assert capture['required_assets']==receipt['assets']
    calls=[]
    def never(*args):calls.append(args);raise AssertionError('preparation must not execute')
    collector=evidence_contract('sglang_owned_buffer_trial_collector',plan,receipt,send_group=never,capture_source=never)
    assert type(collector) is SglangReuseABufferTrialCollector and calls==[]
    selected=executor_factory('stream_buffer','sglang-owned-buffer-recording',version)
    assert callable(selected)
    assert executor_factory('stream_buffer','sglang-owned-buffer-recording','0.5.24') is None
    files={p.name for p in recipe_files()}
    assert {'sglang_reuse_a_buffer_sensor.py','sglang_reuse_a_buffer_session.py','sglang_reuse_a_buffer_uvicorn_sources.json'}<=files
    assert all(sha256_hex(raw)==receipt['assets'][name]['sha256'] for name,raw in assets.items())
    assert not any(n in sys.modules for n in ('sglang','torch','vllm','uvicorn'))
