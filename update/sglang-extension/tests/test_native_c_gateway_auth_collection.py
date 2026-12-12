"""Unchanged private reader/proc checks -> actual same observer PID packet."""
from pathlib import Path
import copy,json,subprocess,sys
import pytest
from test_native_c_gateway_auth import record
from guard_sglang.native_c.gateway_auth_collection import gateway_reader,project_gateway_packet


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_actual_separate_reader_and_owned_current_process_original_remain_bound(version,tmp_path):
    env,pol,raw,prepared=record(tmp_path,version)
    source=gateway_reader(prepared,env=env,policy=pol)
    child=subprocess.run([sys.executable,'-c',source],capture_output=True,timeout=10)
    assert child.returncode==0,child.stderr.decode()
    packet=json.loads(child.stdout)
    summary,raws=project_gateway_packet(packet,prepared,env=env,policy=pol)
    assert summary['all_current_process_contexts_verified'] and summary['all_source_recordings_complete']
    assert next(iter(raws.values()))==raw
    assert not summary['producer_authenticated'] and not summary['whole_check_verified']
    # A different PID/start/clock is not repaired by matching filenames.
    changed=copy.deepcopy(packet);changed['files'][0]['context_after']['start_ticks']+=1
    altered,_=project_gateway_packet(changed,prepared,env=env,policy=pol)
    assert not altered['all_current_process_contexts_verified']
    changed=copy.deepcopy(packet);changed['files'][0]['sha256']='9'*64
    with pytest.raises(ValueError):project_gateway_packet(changed,prepared,env=env,policy=pol)
