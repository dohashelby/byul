"""Pinned independent declaration inputs; no package/entrypoint executes."""
from copy import deepcopy
import base64
import csv
import io
import json
import pytest
from guard_sglang.native_b import record_selection as selection,artifacts


def rows_raw(rows):
    stream=io.StringIO(newline='');writer=csv.writer(stream,lineterminator='\n');writer.writerows(rows)
    return stream.getvalue().encode()


def hash_field(raw):
    return 'sha256='+base64.urlsafe_b64encode(bytes.fromhex(selection.reader.sha(raw))).decode().rstrip('=')


def world(version='0.5.23'):
    rows=[['pkg/model.py',hash_field(b'EXAMPLE never imported\n'),'23'],
        ['pkg/native.so',hash_field(b'EXAMPLE bytes, not a library'),'28'],['pkg.dist-info/RECORD','','']]
    raw=rows_raw(rows)
    config={'schema':'guard-sglang-record-selection-input/1','version':version,'image_proof_sha256':'e'*64,
        'root_id':'venv','root_path':'/EXAMPLE/approved','installation_relative':'lib/site-packages',
        'record_relative':'lib/site-packages/pkg.dist-info/RECORD','approved_record_sha256':selection.reader.sha(raw),
        'selected_relatives':[row[0] for row in rows],'role_overrides':{}}
    return config,raw,rows


@pytest.mark.parametrize('version',['0.5.22','0.5.23'])
def test_declarations_become_explicit_actual_read_inputs_without_installed_byte_claim(version):
    config,raw,_=world(version);result=selection.prepare_record_selection(config,raw)
    assert result['record_declared_selection_ready'] and len(result['artifacts'])==3
    assert result['approved_selection_sha256']==selection.reader.sha(result['approved_selection_utf8'].encode('utf-8'))
    native=next(a for a in result['artifacts'] if a['relative'].endswith('.so'))
    assert native['role']=='native_dependency' and not native['require_executable_mapping']
    record=next(a for a in result['artifacts'] if a['relative'].endswith('/RECORD'))
    assert record['sha256']==config['approved_record_sha256'] and record['max_bytes']==len(raw)
    assert result['declarations'][-1]['digest_basis']=='pinned_record_file_bytes'
    assert not result['current_installed_file_bytes_verified'] and not result['actual_approved_image_file_bytes_verified']
    assert not result['active_dependency_use_verified'] and not result['whole_scope_complete']
    assert json.loads(json.dumps(result))==result


@pytest.mark.parametrize('damage',['no-row','duplicate-row','no-hash','wrong-algorithm','noncanonical-base64','no-size','too-large'])
def test_missing_or_unsupported_declarations_do_not_fill_from_observation(damage):
    config,raw,rows=world();config['selected_relatives']=['pkg/model.py']
    if damage=='no-row':rows.pop(0)
    elif damage=='duplicate-row':rows.append(deepcopy(rows[0]))
    elif damage=='no-hash':rows[0][1]=''
    elif damage=='wrong-algorithm':rows[0][1]=rows[0][1].replace('sha256=','sha512=')
    elif damage=='noncanonical-base64':rows[0][1]+='='
    elif damage=='no-size':rows[0][2]=''
    else:rows[0][2]=str(1073741825)
    raw=rows_raw(rows);config['approved_record_sha256']=selection.reader.sha(raw)
    result=selection.prepare_record_selection(config,raw)
    assert result['missing'] and not result['record_declared_selection_ready']
    assert result['approved_selection_utf8'] is None and not result['artifacts']


@pytest.mark.parametrize('damage',['hash','version','root-type','escape','duplicate-selection','missing-selection','role','unselected-role','csv','row-shape'])
def test_unapproved_or_malformed_input_rejects_cleanly(damage):
    config,raw,rows=world()
    if damage=='hash':config['approved_record_sha256']='0'*64
    elif damage=='version':config['version']=[]
    elif damage=='root-type':config['root_id']=[]
    elif damage=='escape':config['selected_relatives'][0]='../outside'
    elif damage=='duplicate-selection':config['selected_relatives']*=2
    elif damage=='missing-selection':config['selected_relatives']=None
    elif damage=='role':config['role_overrides']={'pkg/model.py':[]}
    elif damage=='unselected-role':config['role_overrides']={'outside.py':'entrypoint'}
    else:
        raw=b'"unterminated\n' if damage=='csv' else b'pkg/file,only-two\n'
        config['approved_record_sha256']=selection.reader.sha(raw)
    with pytest.raises(ValueError):selection.prepare_record_selection(config,raw)


def test_partial_declarations_keep_qualified_files_and_missing_with_exact_image_proof():
    config,raw,rows=world();rows[0][1]='';raw=rows_raw(rows);config['approved_record_sha256']=selection.reader.sha(raw)
    config['role_overrides']={'pkg/native.so':'source'}
    result=selection.prepare_record_selection(config,raw)
    assert len(result['artifacts'])==2 and len(result['missing'])==1
    assert not result['record_declared_selection_ready']
    assert result['approved_selection']['image_proof_sha256']==config['image_proof_sha256']
    assert next(a for a in result['artifacts'] if a['relative'].endswith('.so'))['role']=='source'
    assert 'pkg/model.py' not in repr(result['missing'])  # Missing inputs contain path fingerprints only.


def test_explicit_selected_subset_of_larger_manifest_is_not_all_distribution_coverage():
    config,raw,rows=world();config['selected_relatives']=['pkg/model.py']
    rows.extend([[f'other/{n}.py','',''] for n in range(8192)])
    raw=rows_raw(rows);config['approved_record_sha256']=selection.reader.sha(raw)
    result=selection.prepare_record_selection(config,raw)
    assert result['record_declared_selection_ready'] and len(result['artifacts'])==1
    assert result['selected_record_paths']==1 and not result['whole_scope_complete']


@pytest.mark.parametrize('declared_size',[5,6])
def test_current_complete_file_evidence_compares_declared_size_separately_from_hash(declared_size):
    from test_native_b_artifacts import world as wire
    probe,_,packet,envelope=wire()
    probe['artifacts'][0]['relative']='lib/native.so';packet['artifacts'][0]['relative_sha256']=selection.reader.sha(b'lib/native.so')
    envelope['stdin_sha256']=selection.reader.sha(artifacts.canonical(probe))
    raw=rows_raw([['native.so','sha256='+base64.urlsafe_b64encode(bytes.fromhex('f'*64)).decode().rstrip('='),str(declared_size)]])
    config={'schema':'guard-sglang-record-selection-input/1','version':'0.5.23','image_proof_sha256':'e'*64,
        'root_id':'selected','root_path':'/EXAMPLE/approved','installation_relative':'lib',
        'record_relative':'lib/pkg.dist-info/RECORD','approved_record_sha256':selection.reader.sha(raw),
        'selected_relatives':['native.so'],'role_overrides':{}}
    result=selection.review_record_selection(config,raw,probe_envelope=envelope,probe_config=probe,
        batch_total_file_bytes=100,collections=[])
    assert result['declared_selected_file_comparison_complete']
    assert result['selected_actual_bytes_and_sizes_match_record']==(declared_size==5)
    assert result['distinct_selected_file_observation_count']==1
    assert result['distinct_deviating_file_count']==(declared_size!=5)
    assert result['file_observations'][0]['complete_file_digest_matches_record']
    # Other unselected native library coverage remains a separate real gap.
    assert 'native_scope_selection_incomplete' in result['native_scope_review']['missing']
    assert not result['actual_policy_violation_verified'] and not result['whole_scope_complete']
    assert json.loads(json.dumps(result))==result


def test_empty_record_selection_remains_missing_not_success():
    from test_native_b_artifacts import world as wire
    config,raw,rows=world();config['selected_relatives']=['not-present.py']
    probe,_,_,envelope=wire()
    result=selection.review_record_selection(config,raw,probe_envelope=envelope,probe_config=probe,
        batch_total_file_bytes=100,collections=[])
    assert result['missing']==['record_declared_selection_incomplete'] and not result['file_observations']
    assert not result['declared_selected_file_comparison_complete'] and not result['selected_actual_bytes_and_sizes_match_record']


@pytest.mark.parametrize('name,native',[('libcudart.so.12',True),('libstdc++.so.6.0.33',True),
    ('library.so',True),('library.so.backup',False),('library.so.1/config.py',False),('library.so.12.stub',False)])
def test_versioned_shared_library_paths_remain_declared_native_hints_only(name,native):
    config,raw,rows=world();rows[1][0]=name;config['selected_relatives']=[name]
    raw=rows_raw(rows);config['approved_record_sha256']=selection.reader.sha(raw)
    result=selection.prepare_record_selection(config,raw);item,=result['artifacts']
    assert (item['role']=='native_dependency')==native
    assert not item['require_executable_mapping']
    assert not result['active_dependency_use_verified'] and not result['current_installed_file_bytes_verified']
    assert not result['actual_approved_image_file_bytes_verified']
