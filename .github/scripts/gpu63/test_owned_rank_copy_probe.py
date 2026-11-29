import json
import uuid

import pytest

from owned_rank_copy_probe import capture


def test_only_fresh_owned_copy_files_are_selected_and_removed(tmp_path, monkeypatch):
    owner = str(uuid.uuid4())
    monkeypatch.setenv('BYUL_B_OBSERVER_POD_UID',owner)
    existing = tmp_path/'outside-this-invocation'
    existing.write_text('unchanged')
    result = capture(owner,uuid.uuid4().hex,test_root=tmp_path)
    assert sorted(x.name for x in tmp_path.iterdir()) == [existing.name]
    assert existing.read_text() == 'unchanged'
    assert len(result['selection'])==2 and {row['recipient_id'] for row in result['selection']}=={uuid.UUID(owner).hex}
    assert all(row['within_rule_deadline'] and row['absence_confirmed_with_enoent'] for row in result['treatments_observed'])
    assert 'never authenticates' not in json.dumps(result)


def test_invalid_pod_ownership_cannot_create_test_copies(tmp_path, monkeypatch):
    monkeypatch.setenv('BYUL_B_OBSERVER_POD_UID',str(uuid.uuid4()))
    with pytest.raises(ValueError,match='outside'):
        capture(str(uuid.uuid4()),uuid.uuid4().hex,test_root=tmp_path)
    assert not list(tmp_path.iterdir())
