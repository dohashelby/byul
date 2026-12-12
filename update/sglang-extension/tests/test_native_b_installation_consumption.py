"""Actual own source-wrapper facts -> installation consumer; EXAMPLE only."""
from copy import deepcopy
import pytest
from guard_sglang.native_b import installation_consumption as link
from test_native_b_installation import world
from test_native_b_supply_analysis import produce,MODEL
from test_native_b_live import ENV


def fixture(tmp_path,monkeypatch,version):
    capture=produce(tmp_path,monkeypatch,version)
    call=next(c for c in capture['projection']['recordings'][0]['summary']['consumption_calls'] if c['source_module']==MODEL and c['actual_body_execution_observed'])
    config,_,packet,envelope=world(version);config['environment_sha256']=ENV['sha256'];packet['environment_sha256']=ENV['sha256']
    selected=config['source_files'][0];selected['sha256']=call['source_sha256'];packet['source_files'][0]['sha256']=call['source_sha256']
    from guard_sglang.native_b.installation import canonical,reader
    envelope['stdin_sha256']=reader.sha(canonical(config))
    mapping=[{'module':MODEL,'root':selected['root'],'relative':selected['relative']}]
    return capture,config,packet,envelope,mapping


def correlate(capture,config,envelope,mapping):
    return link.correlate_installation_consumption(capture,envelope,config=config,module_files=mapping,
        environment_ref=ENV,target_sha256='b'*64,launch_argv_sha256='7'*64,capture_attempt_sha256='d'*64)


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_source_qualified_body_return_matches_selected_installed_bytes_without_authorization_claim(tmp_path,monkeypatch,version):
    capture,c,p,e,mapping=fixture(tmp_path,monkeypatch,version);result=correlate(capture,c,e,mapping)
    assert result['selected_python_body_to_installed_file_correspondence_complete'] and result['observations']
    assert all(r['selected_installed_source_digest_matches'] and r['actual_python_body_return_observed'] for r in result['observations'])
    assert not result['whole_scope_complete'] and not result['actual_import_authorization_verified']
    assert not result['all_dependency_code_executed_verified'] and not result['producer_authenticated']
    assert 'EXAMPLE-not-retained' not in repr(result)


@pytest.mark.parametrize('damage',['other-worker','body-unobserved','wrong-source','cleanup','origin','source-rejected'])
def test_source_metadata_worker_or_other_body_cannot_fill_actual_consumption(tmp_path,monkeypatch,damage):
    capture,c,p,e,mapping=fixture(tmp_path,monkeypatch,'0.5.23');summary=capture['projection']['recordings'][0]['summary']
    if damage=='other-worker':summary['context']={**summary['context'],'pid':summary['context']['pid']+1}
    elif damage=='body-unobserved':
        for call in summary['consumption_calls']:call['actual_body_execution_observed']=False
    elif damage=='wrong-source':
        for call in summary['consumption_calls']:call['source_sha256']='0'*64
    elif damage=='cleanup':e['transport_report']['cleanup_errors']=['EXAMPLE-secret']
    elif damage=='origin':capture['data_origin']='DECLARED'
    else:summary['source_modules_rejected']=['EXAMPLE-rejected']
    result=correlate(capture,c,e,mapping)
    assert not result['selected_python_body_to_installed_file_correspondence_complete'] and result['missing']


@pytest.mark.parametrize('damage',['version','binding','attempt','module-type','module-unapproved','duplicate'])
def test_wrong_scope_or_undeclared_module_mapping_fails_cleanly(tmp_path,monkeypatch,damage):
    capture,c,p,e,mapping=fixture(tmp_path,monkeypatch,'0.5.23')
    if damage=='version':c['version']='0.5.22'
    elif damage=='binding':capture['binding_sha256']='0'*64
    elif damage=='attempt':c['attempt_sha256']='0'*64
    elif damage=='module-type':mapping[0]['module']=[]
    elif damage=='module-unapproved':mapping[0]['relative']='EXAMPLE-other.py'
    else:mapping*=2
    with pytest.raises(ValueError):correlate(capture,c,e,mapping)
