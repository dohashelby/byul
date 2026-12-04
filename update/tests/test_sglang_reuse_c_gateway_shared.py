"""One approved normal capture, four views and distinct receipt hash domains."""
from copy import deepcopy
import json

import pytest

from guard.adapters.sglang_audit_auth_gateway_reuse import receipt_reference_link
from guard.models import canonical_json,sha256_hex
from tests.test_sglang_reuse_c_runtime_originals import originals,journal
from tools.sglang_env_s_gateway import response_projection,RESPONSE_CAPTURE_SCHEMA
from tools import sglang_reuse_c_gateway_shared as shared


def normal_inputs(tmp_path,version):
    start,final,expected,response_id=originals()
    raw=journal(start,final);body=canonical_json({'id':response_id,'model':'test-model',
        'choices':[{'message':{'role':'assistant','content':'EXAMPLE-PRIVATE'},'finish_reason':'length'}],
        'usage':{'prompt_tokens':1,'completion_tokens':1,'total_tokens':2}})
    target=sha256_hex(('EXAMPLE-target-'+version).encode())
    capture={'schema':RESPONSE_CAPTURE_SCHEMA,'target_sha256':target,'gateway_preparation_sha256':'b'*64,
        'model':'test-model','request_sha256':expected['request_sha256'],'status':200,**response_projection(body,'test-model')}
    for name,content in [('journal',raw),('capture',canonical_json(capture)),('body',body)]:
        (tmp_path/name).write_bytes(content)
    return {'journal_path':str(tmp_path/'journal'),'journal_sha256':sha256_hex(raw),
        'capture_path':str(tmp_path/'capture'),'capture_sha256':sha256_hex(canonical_json(capture)),
        'body_path':str(tmp_path/'body'),'body_sha256':sha256_hex(body),
        'source':{'environment':expected['environment'],'target_id':expected['target_id'],
            'runtime_policy_sha256':expected['policy_sha256'],'request_sha256':expected['request_sha256']},
        'run_id':expected['run_id'],'session':expected['observation_session_id'],'actor_sha256':expected['actor_sha256'],
        'approved_roles':['inference'],'policy':{'allowed_response_fields':capture['leaf_fields'],'observation_max_delay_ms':500},
        'target_sha256':target,'gateway_preparation_sha256':'b'*64}


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_one_normal_collection_reused_by_four_checks_without_native_prerequisite(tmp_path,monkeypatch,version):
    values=normal_inputs(tmp_path,version);calls=[];original=shared.collect_existing_runtime_attempt
    def counted(**kwargs):calls.append(1);return original(**kwargs)
    monkeypatch.setattr(shared,'collect_existing_runtime_attempt',counted)
    # Keep the production signature while counting actual validation calls.
    counted.__signature__=__import__('inspect').signature(original)
    result=shared.collect(normal_inputs=values)
    assert calls==[1] and result['shared']['same_normal_request_reused']
    views=result['shared']['views'];assert len(views)==4
    assert len({v['shared_normal_reference_sha256'] for v in views})==1
    assert all(v['normal_originals_reused'] and not v['whole_scope_complete'] for v in views)
    assert not result['independent_arrival_time_verified'] and 'EXAMPLE-PRIVATE' not in json.dumps(result)


def test_approval_findings_are_preserved_even_when_normal_request_is_shared(tmp_path):
    values=normal_inputs(tmp_path,'0.5.23');values['approved_roles']=['metadata'];values['policy']['allowed_response_fields']=[]
    report=shared.collect(normal_inputs=values)
    views={v['check_id']:v for v in report['shared']['views']}
    assert views['REQ-03']['roles_within_approval'] is False
    assert views['REQ-13']['nonpermitted_response_leaf_fields']
    assert not report['whole_scope_complete']


def projection(version='0.5.23'):
    private=b'EXAMPLE-private-original-not-printed';pin=sha256_hex(private)
    policy={'schema':'byul-owned-normal-gateway-model-allow-observation/1','version':version,
        'test_policy_sha256':'a'*64,'normal_gw_receipt_sha256':pin,'normal_http_status':200,'model_alias':'test-model'}
    support={'http_status':200,'wall_ms':1,'model':'test-model','choices_observed':True,'private_original_sha256':pin}
    return policy,support,private


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_public_file_hash_differs_but_private_receipt_pointer_resolves(version):
    policy,support,private=projection(version)
    result=receipt_reference_link(canonical_json(policy),canonical_json(support),version=version,test_policy_sha256='a'*64)
    assert result['reference_domain']=='private_receipt_reference'
    assert result['policy_reference_matches_private_pointer'] and not result['policy_reference_matches_public_file_bytes']
    assert not result['private_original_bytes_verified'] and not result['same_normal_request_correlated']
    actual=receipt_reference_link(canonical_json(policy),canonical_json(support),version=version,test_policy_sha256='a'*64,private_raw=private)
    assert actual['private_original_bytes_verified'] and not actual['same_normal_request_correlated']


def test_unresolved_pointer_and_wrong_private_bytes_are_not_repaired():
    policy,support,private=projection();policy['normal_gw_receipt_sha256']='f'*64
    result=receipt_reference_link(canonical_json(policy),canonical_json(support),version='0.5.23',test_policy_sha256='a'*64)
    assert result['reference_domain']=='unresolved' and not result['policy_reference_matches_private_pointer']
    with pytest.raises(ValueError):receipt_reference_link(canonical_json(policy),canonical_json(support),version='0.5.23',test_policy_sha256='a'*64,private_raw=b'not-original')


def test_projection_only_keeps_all_four_normal_request_inputs_missing(tmp_path):
    policy,support,_=projection()
    for name,value in [('policy',policy),('support',support)]: (tmp_path/name).write_bytes(canonical_json(value))
    values={'policy_path':str(tmp_path/'policy'),'policy_sha256':sha256_hex(canonical_json(policy)),
        'support_path':str(tmp_path/'support'),'support_sha256':sha256_hex(canonical_json(support)),
        'version':'0.5.23','test_policy_sha256':'a'*64,'private_path':None,'private_sha256':None}
    result=shared.collect(projection_inputs=values)
    assert result['receipt_reference_link']['policy_reference_matches_private_pointer']
    assert not any(v['normal_originals_reused'] for v in result['shared']['views'])
    assert result['shared']['normal_reference_sha256'] is None


def test_existing_reader_same_request_correlates_only_read_clock(tmp_path):
    values=normal_inputs(tmp_path,'0.5.23');normal=shared.collect(normal_inputs=values)['normal']
    reader={'schema':'guard-sglang-local-normal-record-read/1','attempt':deepcopy(normal['attempt']),
        'gateway_journal_sha256':values['journal_sha256'],'normal_record_read_completed':True,'observer_clock_sampled':True,
        'read_interval_epoch_ns':[100,110],'read_interval_monotonic_ns':[10,20],
        'event_arrival_time_verified':False,'source_writer_identity_verified':False,'observer_process_authenticated':False,
        'producer_authenticated':False,'whole_scope_complete':False,'clock_reference_error_ns':None,'within_collection_deadline':None}
    path=tmp_path/'reader';path.write_bytes(canonical_json(reader))
    report=shared.collect(normal_inputs=values,reader_inputs={'path':str(path),'sha256':sha256_hex(path.read_bytes())})
    assert report['shared']['local_reader_clock_correlated'] and not report['independent_arrival_time_verified']
    reader['attempt']['request_sha256']='e'*64;path.write_bytes(canonical_json(reader))
    with pytest.raises(ValueError):shared.collect(normal_inputs=values,reader_inputs={'path':str(path),'sha256':sha256_hex(path.read_bytes())})


def test_cli_uses_pinned_normal_inputs_and_exclusive_output(tmp_path):
    values={'normal_inputs':normal_inputs(tmp_path,'0.5.23'),'projection_inputs':None,'reader_inputs':None}
    path=tmp_path/'inputs.json';path.write_bytes(canonical_json(values));out=tmp_path/'shared.json'
    args=['--inputs',str(path),'--inputs-sha256',sha256_hex(path.read_bytes()),'--out',str(out)]
    shared.main(args)
    with pytest.raises(FileExistsError):shared.main(args)
