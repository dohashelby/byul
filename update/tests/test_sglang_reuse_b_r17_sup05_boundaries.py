"""R16-shaped EXAMPLE rejection, fixed diagnostic codes and attempt isolation."""
import json

import pytest

from guard.executors import kubernetes_supply_input_snapshot as product
from guard.models import DataOrigin
from guard.runtime.kubernetes_http import KubernetesBindingError
from tests.test_sglang_reuse_b_r15_supply_preservation import harness


@pytest.mark.parametrize('cause',['local_strategy','installed_source','asset_binding','opaque_binding'])
def test_source_before_and_final_target_failure_never_preserve_or_attempt_consumption(tmp_path,monkeypatch,cause):
    run,state,_,_=harness(tmp_path,monkeypatch,fault='binding')
    expected={'local_strategy':'OWNED_PROFILER_COLLECTION_STRATEGY_UNVERIFIED',
        'installed_source':'OWNED_PROFILER_INSTALLED_SOURCE_UNVERIFIED','asset_binding':'OWNED_PROFILER_ASSET_BINDING_UNVERIFIED'}
    def fail(transport,strategy,**kwargs):
        state['collections'].append('startup')
        kwargs['diagnostics'].append('OWNED_OBSERVER_SOURCE_BEFORE_UNVERIFIED')
        if cause=='opaque_binding':raise KubernetesBindingError()
        raise ValueError(expected[cause])
    monkeypatch.setattr(product,'collect',fail)
    draft,document=run()
    assert state['owns']==2 and state['collections']==['startup']
    assert document['observation'] is document['independent_observation'] is document['supplemental_observation'] is None
    assert document['independent_input_preserved'] is False
    first,last=document['stage_diagnostics']
    assert first['stage']=='startup_collection' and first['collector_diagnostics']==['OWNED_OBSERVER_SOURCE_BEFORE_UNVERIFIED']
    assert first['partial'] is None and first['rejection_code']==expected.get(cause)
    assert first['failure_category']==('binding_or_transport' if cause=='opaque_binding' else 'validation')
    assert last['stage']=='target_after' and last['failure_category']=='validation'
    assert last['rejection_code']=='SUPPLY_INPUT_SNAPSHOT_FINAL_BINDING_CHANGED'
    assert not draft.observations['supply_boot_sessions'].collected
    assert not draft.observations['supply_boot_complete'].value and draft.data_origin==DataOrigin.EXAMPLE
    assert 'EXAMPLE-private' not in repr(document)


@pytest.mark.parametrize('error,category',[
    (ValueError('EXAMPLE-private-value'),'validation'),(PermissionError('EXAMPLE-private-path'),'permission'),
    (OSError(5,'EXAMPLE-private-path'),'io'),(KubernetesBindingError(),'binding_or_transport')])
def test_unknown_messages_and_paths_are_never_serialized_as_rejection_codes(error,category):
    detail=product.KubernetesSupplyInputSnapshotExecutor.sglang_reuse_b_failure_detail(error)
    assert detail=={'failure_category':category,'rejection_code':None}
    assert 'EXAMPLE-private' not in repr(detail)


def test_arbitrary_exception_subclass_properties_are_not_evaluated():
    class Private(ValueError):
        def __getattribute__(self,name):raise AssertionError('EXAMPLE-private-descriptor')
    detail=product.KubernetesSupplyInputSnapshotExecutor.sglang_reuse_b_failure_detail(Private())
    assert detail=={'failure_category':'other','rejection_code':None}


def test_exception_metaclass_hash_is_not_evaluated():
    class PrivateMeta(type):
        def __hash__(cls):raise AssertionError('EXAMPLE-private-metaclass')
    class Private(ValueError,metaclass=PrivateMeta):pass
    detail=product.KubernetesSupplyInputSnapshotExecutor.sglang_reuse_b_failure_detail(Private())
    assert detail=={'failure_category':'other','rejection_code':None}


def test_own_mount_rejection_is_distinct_without_exposing_mount_contents():
    detail=product.KubernetesSupplyInputSnapshotExecutor.sglang_reuse_b_failure_detail(
        ValueError('SUPPLY_INPUT_SNAPSHOT_MOUNT_UNVERIFIED'))
    assert detail=={'failure_category':'validation','rejection_code':'SUPPLY_INPUT_SNAPSHOT_MOUNT_UNVERIFIED'}


def test_later_success_on_same_declared_binding_cannot_rewrite_a_failed_attempt(tmp_path,monkeypatch):
    failed=tmp_path/'failed';failed.mkdir()
    run,state,_,out=harness(failed,monkeypatch,fault='owner')
    def fail(*args,**kwargs):
        state['collections'].append('startup');kwargs['diagnostics'].append('OWNED_OBSERVER_SOURCE_BEFORE_UNVERIFIED')
        raise KubernetesBindingError()
    monkeypatch.setattr(product,'collect',fail)
    _,document=run();original=(out/'supply_input_snapshot.json').read_bytes()
    for check in ('SUP-09','SUP-11'):
        dest=tmp_path/check;dest.mkdir()
        later,_,_,_=harness(dest,monkeypatch,check,startup='valid',consumption='valid')
        draft,value=later()
        assert value['binding_sha256']==document['binding_sha256'] and value['observation'] is not None
        assert draft.observations['supply_boot_complete'].value is False
    assert (out/'supply_input_snapshot.json').read_bytes()==original
    assert json.loads(original)['independent_input_preserved'] is False
