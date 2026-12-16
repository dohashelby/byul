"""Actual authenticated Gateway list/detail lookup past the default tail."""
from urllib.parse import urlencode
import pytest
from test_tool_job_roles_gateway import gateway
from test_scoped_observation_history import journal, row


@pytest.mark.parametrize('source',['hubble','tetragon'])
def test_actual_gateway_scoped_list_evidence_id_and_authorization(gateway,source):
    q=journal(gateway.tmp_path/'data',[{**row(n,source),'binary':'/private/scoped-fixture'} for n in range(1,9)])
    scope=dict(source=source,**{'from':'2026-12-16T04:45:00Z','to':'2026-12-16T04:46:00Z'})
    suffix='?'+urlencode(scope)
    status,_,body=gateway.request('GET','/api/observations'+suffix)
    assert status==200 and body['counts']['total']==8
    assert len(body['observations'])==8 and not body['window']['truncated']
    assert '/private/scoped-fixture' not in str(body)
    for n in range(1,9):
        params={**scope,'event_id':'feed:'+f'{n:064x}'}
        status,_,detail=gateway.request('GET','/api/observations/evidence?'+urlencode(params))
        assert status==200 and any(r['event_key']==f'{n:064x}' for r in detail['observations'])
    assert gateway.request('GET','/api/observations'+suffix,principal=None)[0]==401
    assert gateway.request('GET','/api/observations'+suffix,principal='support')[0]==403
    assert gateway.request('GET','/api/observations?source='+source+'&event_id=feed:bad')[0]==400
