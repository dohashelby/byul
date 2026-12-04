"""Actual normal EXAMPLE collection survives normalization without native claims."""
import json
import pytest
from guard.core.run import _normalize
from guard.executors.kubernetes_candidate_profiler_control import KubernetesCandidateProfilerControlExecutor
from guard.judges.rule_table import RuleTableJudge
from guard.models import DataOrigin,ExecStatus,Verdict
from tests.builders import evidence
from tests.test_sglang_profiler_control import world,PACK,SLOTS,PRIVATE


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('combined',[False,True])
def test_normal_sealed_worker_metadata_is_final_input_separate_from_api_causality(tmp_path,version,combined):
    env,target,prepared,cfg,values,runner,calls,binding=world(tmp_path,version,combined=combined)
    draft=KubernetesCandidateProfilerControlExecutor(cfg,runner=runner).run(PACK.checks['LIF-14'],env,values,None,tmp_path/'work')
    assert draft.status==ExecStatus.COMPLETED and draft.data_origin==DataOrigin.EXAMPLE
    document=json.loads(draft.artifacts[0].path.read_bytes());projection=document['native']['projection']
    normalized=_normalize(PACK.checks['LIF-14'],draft)['observations']
    steps=normalized['activation_steps']['value'];assert steps[:8]==document['trials']
    worker,=steps[8:];assert worker['step']=='source-bound-backend-observations'
    assert worker['session']==projection['session']
    assert worker['prepared_sha256']==values['profiler_prepared_sha256']
    assert worker['observed_manager_sequences']==projection['observed_manager_sequences']
    assert worker['recording_calls'][0]['calls']==projection['recordings'][0]['summary']['calls']
    assert worker['final_transport_and_cleanup_verified'] is True
    assert all(worker[k] is False for k in ('api_to_worker_causality_verified','actual_backend_collection_stopped_verified',
        'actual_trace_output_completed_verified','gpu_resource_release_verified','whole_scope_complete'))
    result=RuleTableJudge().judge(PACK.checks['LIF-14'],evidence(check_id='LIF-14',observations=normalized),PACK.checks['LIF-14'].judge.params,{})
    assert result.verdicts['security']==Verdict.UNKNOWN and calls['http']==list(SLOTS)
    assert PRIVATE not in repr(steps) and 'request_id_sha256' not in repr(steps)
