"""Existing observer/closed codec returns, not native cache or policy effects."""
from copy import deepcopy
from functools import partial
import pytest
from guard_sglang.native_b import cache_lineage
from test_native_b_cache_lineage import produce, review


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('hit_none,publication_none',[(True,False),(False,True),(True,True)])
def test_existing_observer_records_none_without_inventing_cold_or_refusal(version,hit_none,publication_none,tmp_path,monkeypatch):
    capture=produce(tmp_path,monkeypatch,version,hit_none=hit_none,publication_none=publication_none)
    before=deepcopy(capture);value=review(capture);outcomes=value['operation_returns']
    assert capture==before and len(outcomes)==2
    by_point={r['point']:r for r in outcomes}
    assert by_point['cache.find_prebuilt']['returned_none'] is hit_none
    assert by_point['cache.commit_build']['returned_none'] is publication_none
    for r in outcomes:
        assert r['source_bound_return_observed'] and r['call_seq']<r['return_seq']
        assert not r['cold_cache_or_warm_hit_verified'] and not r['actual_publication_or_refusal_verified']
        assert not r['cache_policy_enforcement_verified']
        if r['returned_none']:assert not r['returned_candidate_file_metadata_observed']
    steps=value['observations']['supply_boot_sessions']['value']
    assert next(r for r in steps if r.get('step')=='source-bound-cache-operation-returns')['operation_returns']==outcomes
    assert not value['whole_scope_complete'] and not value['cache_policy_enforcement_verified']


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_no_call_is_not_a_source_bound_none_outcome(version,tmp_path,monkeypatch):
    value=review(produce(tmp_path,monkeypatch,version,hits=0,publications=0))
    assert value['operation_returns']==[]
    assert not any(r.get('step')=='source-bound-cache-operation-returns'
        for r in value['observations']['supply_boot_sessions']['value'] or [])


@pytest.mark.parametrize('damage',['physical','source','gap','open','installation'])
def test_missing_source_or_record_integrity_does_not_qualify_api_return(damage,tmp_path,monkeypatch):
    capture=produce(tmp_path,monkeypatch,'0.5.23',hit_none=True,publication_none=True)
    summary=capture['projection']['recordings'][0]['summary']
    if damage=='physical':summary['physical_process_binding_verified']=False
    elif damage=='source':
        for call in summary['calls']:call['source_pair_verified']=False
    elif damage=='gap':summary['gaps'].append('supply_call_end_unobserved')
    elif damage=='open':summary['recording_closed']=False
    else:summary['observer_installations']['OWN']=False
    value=cache_lineage.review_cache_records(capture['projection']['recordings'])
    assert value['operation_returns']==[] and not value['whole_scope_complete']


def test_unknown_scope_does_not_merge_two_return_facts(tmp_path,monkeypatch):
    capture=produce(tmp_path,monkeypatch,'0.5.23',hit_none=True,publication_none=True)
    for call in capture['projection']['recordings'][0]['summary']['calls']:call['input_path_hmac_sha256']=None
    outcomes=cache_lineage.review_cache_records(capture['projection']['recordings'])['operation_returns']
    assert len(outcomes)==2 and outcomes[0]['operation']!=outcomes[1]['operation']
    assert all(not r['scope_path_observed'] and not r['cold_cache_or_warm_hit_verified'] for r in outcomes)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_none_outcomes_survive_existing_guard_evidence_and_report_without_promotion(version,tmp_path,monkeypatch):
    import test_native_b_cache_artifacts as existing
    from guard.models import Evidence
    from guard.store import Store
    saved=[];put=Store.put
    def observe(self,obj,*a,**kw):
        if isinstance(obj,Evidence):saved.append(obj)
        return put(self,obj,*a,**kw)
    monkeypatch.setattr(Store,'put',observe)
    monkeypatch.setattr(existing,'produce',partial(produce,hit_none=True,publication_none=True))
    existing.test_originals_to_existing_guard_and_manifest_exclude_key_without_policy_promotion(version,tmp_path,monkeypatch)
    assert saved
    for ev in saved:
        rows=next(r['operation_returns'] for r in ev.observations['supply_boot_sessions'].value
            if r.get('step')=='source-bound-cache-operation-returns')
        assert len(rows)==2 and all(r['returned_none'] for r in rows)
        assert not ev.observations['supply_boot_complete'].value and ev.hash_ok()


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_original_factory_replays_cache_only_without_importing_unselected_components(version,tmp_path,monkeypatch):
    import builtins
    import test_native_b_cache_artifacts as existing
    from guard_sglang.native_b import cache_artifacts, original_inputs
    from guard_sglang.native_b.startup_inputs import MODEL, REVISION
    from guard.models import sha256_hex, load_pack
    from pathlib import Path
    from tests.builders import environment
    monkeypatch.setattr(existing,'produce',partial(produce,hit_none=True,publication_none=True))
    env=environment(engine={'name':'sglang','version':version},model={'id':MODEL,'revision':REVISION})
    args,_,_=existing.originals(tmp_path,monkeypatch,version,environment_ref=env.ref().model_dump(mode='json'))
    ex=cache_artifacts.CacheArtifactOriginalExecutor(**args)
    pack=load_pack(Path(__file__).resolve().parents[2]/'packs/PACK-BASELINE');check=pack.checks['SUP-07']
    value=ex.prepare(check,env,{});public,private=ex._payloads(value)
    importer=builtins.__import__;blocked={'consumption_executor','profiler_originals','renderer_originals','reader_originals','reader_worker_originals'}
    def selected_only(name,*a,**kw):
        if name.split('.')[-1] in blocked:raise AssertionError('unselected original component imported')
        return importer(name,*a,**kw)
    monkeypatch.setattr(builtins,'__import__',selected_only)
    restored=original_inputs.make_original_executor(kind='cache_artifacts',payloads={**public,**private},
        manifest_sha256=sha256_hex(public[ex.artifact_name]),private_key_raw=args['private_key_raw'],
        **{k:args[k] for k in ('environment_ref','target_sha256','binding_sha256','capture_attempt_sha256')})
    assert restored.prepare(check,env,{})==value


def test_existing_config_type_and_format_do_not_load_other_optional_kinds(monkeypatch):
    import builtins
    from guard_sglang.native_b import original_bundle
    from guard_sglang.native_b.config_executor import ConfigUseReplayExecutor
    importer=builtins.__import__
    def selected_only(name,*a,**kw):
        if name.split('.')[-1] in {'cache_artifacts','consumption_executor','profiler_originals',
                'renderer_originals','reader_originals','reader_worker_originals'}:
            raise AssertionError('unselected optional original type imported')
        return importer(name,*a,**kw)
    monkeypatch.setattr(builtins,'__import__',selected_only)
    assert original_bundle._executor_class('config_use') is ConfigUseReplayExecutor
    assert original_bundle._format('config_use')[0]==ConfigUseReplayExecutor.artifact_name


@pytest.mark.parametrize('kind',[[],{},'unselected-code'])
def test_type_selection_has_no_wire_selected_import(kind):
    from guard_sglang.native_b import original_bundle
    with pytest.raises(ValueError,match='SGLANG_ORIGINAL_BUNDLE_KIND_INVALID'):
        original_bundle._executor_class(kind)
