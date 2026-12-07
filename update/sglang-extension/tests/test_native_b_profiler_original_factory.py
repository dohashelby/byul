"""Selected profiler original module closure, no live control or backend call."""
from pathlib import Path
import builtins
import pytest
from guard.models import canonical_json, sha256_hex, load_pack
from guard_sglang.native_b import original_inputs, profiler_originals, startup_inputs
from tests.builders import environment
from test_native_b_profiler_originals import originals, POLICY


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_selected_profiler_factory_replays_exact_originals_with_no_unrelated_imports(version,tmp_path,monkeypatch):
    env=environment(engine={'name':'sglang','version':version},model={'id':startup_inputs.MODEL,'revision':startup_inputs.REVISION})
    args=originals(tmp_path,monkeypatch,version,environment_ref=env.ref().model_dump(mode='json'))
    policy_sha256=sha256_hex(canonical_json(POLICY))
    ex=profiler_originals.ProfilerTraceOriginalExecutor(**args,policy_values_sha256=policy_sha256)
    check=load_pack(Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE').checks['LIF-14']
    result=ex.prepare(check,env,POLICY);public,private=ex._payloads(result)
    importer=builtins.__import__
    def selected_only(name,*a,**kw):
        if name.split('.')[-1] in {'cache_artifacts','consumption_executor','renderer_originals','reader_originals','reader_worker_originals'}:
            raise AssertionError('unselected optional original type imported')
        return importer(name,*a,**kw)
    monkeypatch.setattr(builtins,'__import__',selected_only)
    restored=original_inputs.make_original_executor(kind='profiler_trace',manifest_sha256=sha256_hex(public[ex.artifact_name]),
        payloads={**public,**private},policy_values_sha256=policy_sha256,
        **{k:args[k] for k in ('environment_ref','target_sha256','binding_sha256','capture_attempt_sha256')})
    assert restored.prepare(check,env,POLICY)==result
    assert result['policy_values_sha256']==policy_sha256
    assert not result['actual_backend_collection_ended_verified']
    assert not result['actual_trace_finalization_verified'] and not result['gpu_resource_release_verified']
    assert not result['policy_declaration_is_actual_authorization_or_backend_proof']
    assert not result['whole_check_verified']
