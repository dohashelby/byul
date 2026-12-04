"""Owned EXAMPLE parent receipt boundaries; no external or engine calls."""
from copy import deepcopy
import json
import pytest
from tests.test_sglang_reuse_b_r15_supply_preservation import harness,product,PACK
from tests.test_sglang_reuse_b_r40_profile_parent import pair
from guard.models import Verdict
from guard.core.run import _normalize
from guard.judges.rule_table import RuleTableJudge
from tests.builders import evidence


def setup(tmp_path,monkeypatch,version,check,mode='normal'):
    transaction=tmp_path/'transaction';transaction.mkdir()
    run,state,_,_=harness(transaction,monkeypatch,check=check,version=version,startup='valid',consumption='valid')
    source=tmp_path/'source';source.mkdir();c,r=pair(source,monkeypatch,version)
    original_collect=product.collect;selector=object()
    class Reader:
        target_sha256='a'*64
        def __init__(self,*args,**kwargs):pass
        def report(self):return {'collection_gap':mode=='transport','cleanup_errors':['EXAMPLE-private-cleanup'] if mode=='cleanup' else []}
    monkeypatch.setattr(product,'KubernetesHTTP',Reader)
    def collected(*args,**kwargs):
        if args[1] is selector:
            if mode in {'unavailable','source','unknown'}:
                kwargs['diagnostics'].extend(['OWNED_OBSERVER_READER_UNAVAILABLE','PROFILER_RECORD_NOT_CLOSED'] if mode=='unavailable'
                    else ['OWNED_OBSERVER_SOURCE_BEFORE_UNVERIFIED'] if mode=='source' else ['EXAMPLE-private-diagnostic'])
                raise ValueError('PROFILER_RECORD_CAPTURE_UNVERIFIED' if mode=='unavailable'
                    else 'OWNED_PROFILER_INSTALLED_SOURCE_UNVERIFIED' if mode=='source' else 'EXAMPLE-private-path-or-token')
            result=deepcopy(r)
            if mode=='binding':result['binding_sha256']='0'*64
            return result
        result=original_collect(*args,**kwargs)
        if result['schema']=='guard-bound-candidate-supply-collection/1':
            for key in ('environment_ref','target_sha256','binding_sha256'):c[key]=r[key]=result[key]
            return c
        return result
    monkeypatch.setattr(product,'collect',collected)
    original_supplemental=product.KubernetesSupplyInputSnapshotExecutor._supplemental
    def supplemental(self,transport,target,strategy,**kwargs):
        strategy['reader_parent_collection']=selector
        return original_supplemental(self,transport,target,strategy,**kwargs)
    monkeypatch.setattr(product.KubernetesSupplyInputSnapshotExecutor,'_supplemental',supplemental)
    return run,state


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('check',['SUP-05','SUP-09'])
def test_actual_cpu_parent_reader_is_received_by_product_without_analysis_stub(tmp_path,monkeypatch,version,check):
    run,state=setup(tmp_path,monkeypatch,version,check);draft,doc=run();obs=doc['observation']
    assert obs['source_consumption']['profile_parent_correspondence']['joined_constructor_count']==1
    assert obs['source_consumption_reader_capture']['projection']['slot']=='sup12'
    assert 'source_consumption_reader_gap' not in obs and state['owns']==2
    normalized=_normalize(PACK.checks[check],draft)['observations']
    assert normalized['supply_boot_sessions']['value'][0]['observation']==obs
    result=RuleTableJudge().judge(PACK.checks[check],evidence(check_id=check,observations=normalized),PACK.checks[check].judge.params,{})
    assert result.verdicts['security']==Verdict.UNKNOWN and draft.observations['supply_boot_complete'].value is False


@pytest.mark.parametrize('mode,stage',[('unavailable','reader_parent_collection'),('source','reader_parent_collection'),
    ('unknown','reader_parent_collection'),('binding','reader_parent_binding'),('transport','reader_parent_transport'),('cleanup','reader_parent_transport')])
def test_example_parent_failure_keeps_independent_facts_and_explicit_bounded_gap(tmp_path,monkeypatch,mode,stage):
    run,state=setup(tmp_path,monkeypatch,'0.5.23','SUP-05',mode);draft,doc=run();obs=doc['observation']
    assert state['owns']==2 and obs['source_consumption']['normal_correspondence']['approved_config_model_fields_observed'] is True
    assert 'source_consumption_reader_capture' not in obs
    assert 'supply_profile_parent_reader_unverified' in obs['source_consumption']['gaps']
    assert 'supply_profile_parent_reader_unverified' in doc['missing']
    diagnostic=obs['source_consumption_reader_diagnostic']
    assert diagnostic['stage']==stage and diagnostic['capture_retained'] is False
    assert set(diagnostic)=={'stage','code','capture_retained','collector_diagnostics','failure_category','rejection_code'}
    assert 'EXAMPLE-private' not in json.dumps(diagnostic)
    if mode=='unknown':assert diagnostic['rejection_code'] is None and not diagnostic['collector_diagnostics']
    if mode=='unavailable':assert diagnostic['collector_diagnostics']==['OWNED_OBSERVER_READER_UNAVAILABLE','PROFILER_RECORD_NOT_CLOSED']
    assert draft.observations['supply_boot_complete'].value is False
