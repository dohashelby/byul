"""Freeze existing REQ06 originals before publication; no dispatch or new actor."""
from copy import deepcopy
from datetime import timedelta
import json
from pathlib import Path
import os
import pytest
from guard.models import canonical_json,sha256_hex,utcnow
from guard.executors.stored_response_contract import stamp
from test_native_c_owned_inputs import inputs
from guard_sglang.native_c.owned_inputs import prepare_owned_inputs,write_owned_inputs


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
@pytest.mark.parametrize('state',['normal','missing_fixture','different_values','extended_window',
    'changed_assessment','changed_source_pin','promoted_actor','nonbytes_late',
    'whitespace_preserved','expired_archive'])
def test_six_originals_are_consistent_before_directory_creation_and_never_refresh_dispatch(tmp_path,version,state):
    kw=inputs(version)
    if state=='expired_archive':kw['observed_at']=(utcnow()-timedelta(seconds=700)).isoformat()
    prepared=prepare_owned_inputs(**kw)
    if state=='missing_fixture':prepared['originals'].pop('fixture_scope')
    elif state=='different_values':
        obj=json.loads(prepared['originals']['values']);obj['stored_session']='2'*32
        prepared['originals']['values']=canonical_json(obj)
    elif state=='extended_window':
        end=(stamp(prepared['scope']['validity_start'])+timedelta(seconds=601)).isoformat()
        prepared['scope']['validity_end']=end;prepared['values']['stored_validity_end']=end
        prepared['originals']['fixture_scope']=canonical_json(prepared['scope'])
        prepared['originals']['values']=canonical_json(prepared['values'])
    elif state=='changed_assessment':
        obj=json.loads(prepared['originals']['installed_source_before_get']);obj['binding_sha256']='0'*64
        prepared['scope']['declaration_capture_sha256']=sha256_hex(canonical_json(obj))
        prepared['originals']['installed_source_before_get']=canonical_json(obj)
        prepared['originals']['fixture_scope']=canonical_json(prepared['scope'])
    elif state=='changed_source_pin':
        key=next(k for k in prepared['values'] if k.endswith('_source_sha256'))
        prepared['values'][key]='0'*64;prepared['originals']['values']=canonical_json(prepared['values'])
    elif state=='promoted_actor':prepared['actor_authenticated']=True
    elif state=='nonbytes_late':prepared['originals']['fixture_scope']='EXAMPLE-invalid-late-original'
    elif state=='whitespace_preserved':
        prepared['originals']['target']=b' \n'+prepared['originals']['target']+b' \n'
    before=deepcopy(prepared);directory=tmp_path/'published'
    if state not in ('normal','whitespace_preserved','expired_archive'):
        with pytest.raises(ValueError,match='SGLANG_OWNED_INPUT_ORIGINAL_INVALID'):
            write_owned_inputs(prepared,directory)
        assert not directory.exists()
    else:
        refs=write_owned_inputs(prepared,directory)
        assert len(refs)==6
        for name,raw in prepared['originals'].items():
            path=Path(refs[name]['path']);assert path.read_bytes()==raw
            assert refs[name]['sha256']==sha256_hex(raw)
            if os.name=='posix':assert path.stat().st_mode&0o777==0o600
        assert not prepared['dispatch_performed'] and not prepared['actor_authenticated']
        assert (stamp(prepared['scope']['validity_end'])-stamp(prepared['scope']['validity_start'])).total_seconds()==600
        if state=='expired_archive':assert stamp(prepared['scope']['validity_end'])<utcnow()
        with pytest.raises(FileExistsError):write_owned_inputs(prepared,directory)
    assert prepared==before
