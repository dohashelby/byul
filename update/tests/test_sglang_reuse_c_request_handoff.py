"""Saved ordinary response/native envelope chain; EXAMPLE CPU data only."""
import json
from pathlib import Path

import pytest

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from tests.test_sglang_reuse_c_native_delivery import inputs, install_reader
from tools.sglang_env_s_gateway import RESPONSE_CAPTURE_SCHEMA, response_projection
from tools import sglang_reuse_c_request_handoff as handoff


def saved_inputs(tmp_path, monkeypatch, version='0.5.23'):
    runtime, values, raw, _, _ = inputs(version)
    # Protected reader is mocked only for Windows CPU tests, as in prior tests.
    paths = {name: str(tmp_path/(name+'.jsonl')) for name in raw}
    for name, content in raw.items():
        Path(paths[name]).write_bytes(content)
    calls = install_reader(monkeypatch, runtime, {paths[k]: v for k,v in raw.items()})
    values.update(gateway_path=paths['gateway'], feed_path=paths['feed'], receipt_path=paths['receipt'])
    final = strict_json(raw['gateway'].splitlines()[-1], limit=128*1024)
    response_id = 'chatcmpl-'+final['request_id']
    body = canonical_json({'id': response_id, 'model': 'test-model',
        'choices': [{'message': {'role': 'assistant', 'content': 'EXAMPLE-PRIVATE-OUTPUT'}, 'finish_reason': 'length'}],
        'usage': {'prompt_tokens': 1, 'completion_tokens': 1, 'total_tokens': 2}})
    capture = {'schema': RESPONSE_CAPTURE_SCHEMA, 'gateway_preparation_sha256': 'b'*64,
        'target_sha256': values['target_sha256'], 'model': 'test-model',
        'request_sha256': values['expected']['request_sha256'], 'status': 200,
        **response_projection(body, 'test-model')}
    for name, content in [('body.json', body), ('capture.json', canonical_json(capture))]:
        (tmp_path/name).write_bytes(content)
    values.update(capture_path=str(tmp_path/'capture.json'), capture_sha256=sha256_hex(canonical_json(capture)),
        body_path=str(tmp_path/'body.json'), body_sha256=sha256_hex(body), gateway_preparation_sha256='b'*64,
        approved_roles=['inference'], policy={'allowed_response_fields': capture['leaf_fields'],
                                            'observation_max_delay_ms': 500})
    return values, calls


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
def test_shared_scope_joins_five_saved_originals_without_promoting_observations(tmp_path, monkeypatch, version):
    values, calls = saved_inputs(tmp_path, monkeypatch, version)
    before = {p: Path(p).read_bytes() for p in (values[k] for k in
        ['gateway_path','feed_path','receipt_path','body_path','capture_path'])}
    result = handoff.collect(**values)
    assert result['same_saved_request_correlated']
    assert result['chain_sha256'] == sha256_hex(canonical_json(result['chain']))
    assert result['chain']['request_sha256'] == values['expected']['request_sha256']
    assert result['normal_capture']['attempt']['response_id_classification_consistent']
    assert result['native_receipt']['delivery']['source_reported_data_origin'] == 'EXAMPLE'
    for key in ['independent_arrival_time_verified','producer_authenticated','sender_authenticated',
                'handler_execution_verified','whole_scope_complete']:
        assert result[key] is False
    assert len(calls) == 3 and calls[0][2] == {}
    assert 'EXAMPLE-PRIVATE' not in json.dumps(result)
    assert all(Path(p).read_bytes() == b for p,b in before.items())


def test_correlation_preserves_original_approval_findings(tmp_path, monkeypatch):
    values, _ = saved_inputs(tmp_path, monkeypatch)
    values['approved_roles'] = ['metadata']
    values['policy']['allowed_response_fields'] = []
    result = handoff.collect(**values)
    assert result['same_saved_request_correlated']
    assert not result['normal_capture']['normal']['roles_within_approval']
    assert result['normal_capture']['normal']['nonpermitted_response_leaf_fields']
    assert not result['whole_scope_complete']


@pytest.mark.parametrize('field', ['request_sha256','target_sha256'])
def test_saved_response_from_another_request_or_target_cannot_join(tmp_path, monkeypatch, field):
    values, _ = saved_inputs(tmp_path, monkeypatch)
    capture = json.loads((tmp_path/'capture.json').read_bytes())
    capture[field] = 'f'*64
    (tmp_path/'capture.json').write_bytes(canonical_json(capture))
    values['capture_sha256'] = sha256_hex(canonical_json(capture))
    with pytest.raises(ValueError, match='C_RUNTIME_CAPTURE_BINDING_INVALID'):
        handoff.collect(**values)


def test_journal_change_between_protected_and_response_reads_fails_exact_pin(tmp_path, monkeypatch):
    values, _ = saved_inputs(tmp_path, monkeypatch)
    # Protected mocked snapshot remains the original, saved file no longer does.
    path = Path(values['gateway_path'])
    path.write_bytes(path.read_bytes()+b' ')
    with pytest.raises(ValueError): handoff.collect(**values)


def test_cli_writes_one_handoff_and_preserves_existing_output(tmp_path, monkeypatch):
    values, _ = saved_inputs(tmp_path, monkeypatch)
    path, out = tmp_path/'inputs.json', tmp_path/'handoff.json'
    path.write_bytes(canonical_json(values))
    args = ['--inputs',str(path),'--inputs-sha256',sha256_hex(path.read_bytes()),'--out',str(out)]
    receipt = handoff.main(args)
    assert receipt['artifact_sha256'] == sha256_hex(out.read_bytes())
    assert receipt['same_saved_request_correlated'] and not receipt['whole_scope_complete']
    with pytest.raises(FileExistsError): handoff.main(args)
