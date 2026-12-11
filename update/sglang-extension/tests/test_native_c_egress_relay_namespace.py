"""Namespace-scoped API list cases only; no actual network/flow operation."""
from copy import deepcopy
import pytest
from guard.models import canonical_json
from guard_sglang.native_c.egress_relay_support import capture_relay_source_support
from test_native_c_egress_relay_support import originals


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','other_namespace','missing_namespace','duplicate_UID'])
def test_namespace_scoped_native_PodList_is_validated_before_requesting_endpoint(version,state):
    pods,endpoint=originals();paths=[]
    if state=='other_namespace':pods['items'][0]['metadata']['namespace']='different'
    if state=='missing_namespace':del pods['items'][0]['metadata']['namespace']
    if state=='duplicate_UID':pods['items'].append(deepcopy(pods['items'][0]))
    def read(path):
        paths.append(path)
        return canonical_json(endpoint if 'endpoints/' in path else pods)
    kwargs=dict(namespace='kube-system',service_name='hubble-relay',engine_node='owned-worker')
    if state!='normal':
        with pytest.raises(ValueError,match='NAMESPACE_PODLIST_CHANGED'):capture_relay_source_support(read,**kwargs)
        assert paths==['/api/v1/namespaces/kube-system/pods']
    else:
        value=capture_relay_source_support(read,**kwargs)
        assert value['selected_relay_support_state']=='BOUND_READY_ENDPOINT_CANDIDATE'
        assert len(paths)==3 and value['source_candidates_stable_across_supplied_reads']
        assert value['actual_flow_channel_available'] is None and not value['decoder_selected']
        assert not value['API_reader_authenticated'] and not value['whole_check_verified']
