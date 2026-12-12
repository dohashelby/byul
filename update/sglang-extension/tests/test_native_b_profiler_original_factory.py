"""Config-shaped factory, original private IO/Guard path, no live profiler."""
from copy import deepcopy
from pathlib import Path
import os,tempfile
import pytest
from guard.models import canonical_json,sha256_hex,load_pack
from tests.builders import environment
from guard_sglang.native_b import profiler_originals as host,original_bundle,supply,startup_inputs
from guard_sglang.provider import SGLangProvider
import test_native_b_profiler_originals as prior


def prepare(tmp_path,monkeypatch,version):
    env=environment(engine={'name':'sglang','version':version},model={'id':startup_inputs.MODEL,'revision':startup_inputs.REVISION})
    source=prior.originals(tmp_path,monkeypatch,version,environment_ref=env.ref().model_dump(mode='json'))
    old=host.ProfilerTraceOriginalExecutor(**source,policy_values_sha256=sha256_hex(canonical_json(prior.POLICY)))
    public,private=old._payloads(host.replay_profiler_trace_originals(**source))
    settings={'directory':'/OWN-unused-private-input','manifest_sha256':sha256_hex(public[old.artifact_name]),
        **{k:source[k] for k in ('environment_ref','target_sha256','binding_sha256','capture_attempt_sha256')},
        'policy_values_sha256':sha256_hex(canonical_json(prior.POLICY))}
    return env,source,old,public,private,settings


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_selected_config_reads_exact_originals_and_reaches_existing_Guard_partial_report(version,tmp_path,monkeypatch):
    env,source,old,public,private,settings=prepare(tmp_path,monkeypatch,version)
    with tempfile.TemporaryDirectory(prefix='owned-b154-profiler-') as parent:
        directory=Path(parent)/'originals';settings['directory']=str(directory)
        config={'profiler_observation':{'trace_originals':deepcopy(settings)}}
        if os.name=='posix':
            os.chmod(parent,0o700);supply.write_assets_bundle(public,private,directory)
        else:
            with pytest.raises(ValueError,match='PRIVATE_READ_REQUIRES_POSIX'):host.profiler_trace_original_factory(config)
            # Portable EXAMPLE IO double uses the same strict original-byte
            # reader. This is not a Windows private-directory success.
            monkeypatch.setattr(original_bundle,'read_replay_original_bundle',lambda path,**kw:
                original_bundle.restore_replay_original_payloads({**public,**private},**kw))
        provider = SGLangProvider()
        factory = provider.executor("profiler_observation", "sglang-owned-profiler-trace-originals-v1", version)
        assert factory is host.profiler_trace_original_factory
        assert Path(host.__file__) in provider.execution_recipe_files(factory)
        before=deepcopy(config);made=factory(config)
        assert config==before and type(made) is type(old) and made.inputs==old.inputs
        def same_executor(**kwargs):
            assert kwargs==made.inputs;return made
        monkeypatch.setattr(prior,'originals',lambda *a,**kw:deepcopy(source))
        monkeypatch.setattr(host,'ProfilerTraceOriginalExecutor',same_executor)
        prior.test_originals_to_guard_evd_res_report_preserve_partial_scope_and_exact_original_manifest(version,tmp_path,monkeypatch)


@pytest.mark.parametrize('bad',[None,{}, {'profiler_observation':[]},
    {'profiler_observation':{'trace_originals':{}}}])
def test_absent_or_unqualified_selection_never_selects_an_archive(bad):
    with pytest.raises(ValueError,match='FACTORY_CONFIG_UNVERIFIED'):host.profiler_trace_original_factory(bad)


@pytest.mark.parametrize('damage',['extra','directory-type','empty-directory','missing-policy'])
def test_input_closure_rejects_unreviewed_fields_before_io(damage):
    settings={'directory':'OWN-unread','manifest_sha256':'a'*64,'environment_ref':{},'target_sha256':'b'*64,
        'binding_sha256':'c'*64,'capture_attempt_sha256':'d'*64,'policy_values_sha256':'e'*64}
    if damage=='extra':settings['payloads']={}
    elif damage=='directory-type':settings['directory']=Path('OWN-unread')
    elif damage=='empty-directory':settings['directory']=''
    else:settings.pop('policy_values_sha256')
    with pytest.raises(ValueError,match='FACTORY_CONFIG_UNVERIFIED'):
        host.profiler_trace_original_factory({'profiler_observation':{'trace_originals':settings}})


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('damage',['target','policy'])
def test_current_scope_and_policy_do_not_rewrite_old_originals(version,damage,tmp_path,monkeypatch):
    env,source,old,public,private,settings=prepare(tmp_path,monkeypatch,version)
    monkeypatch.setattr(original_bundle,'read_replay_original_bundle',lambda path,**kw:
        original_bundle.restore_replay_original_payloads({**public,**private},**kw))
    settings['target_sha256' if damage=='target' else 'policy_values_sha256']='0'*64
    made=host.profiler_trace_original_factory({'profiler_observation':{'trace_originals':settings}})
    assert made.inputs['trace_config_raw']==source['trace_config_raw']
    check=load_pack(Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE').checks['LIF-14']
    with pytest.raises(ValueError):made.prepare(check,env,prior.POLICY)
