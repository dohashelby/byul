"""observer.asgi TERMINATION rows of the campaign composites carry the termination member's file hash.

requalify-e2a7f4b60bf7 (2026-12-07): the /38 API-server journal (pid 1) has 20 `observer.asgi` TERMINATION
rows whose `source_sha256` is the /23 member file `guard_lifecycle_termination.py` (the observer hashes its
own `__file__`, which inside the composite is that member), while the START header names the composite.
The parser compared them with the header and refused the whole journal, so the requalify chain checks
lost its SELECTION and MODULE rows and the LIF-10 capture of pid 1 read `captured: false`. The expected
value is now exactly the profile's pinned member hash (as for the fault composite); the composite's own
hash and any other value stay refused. The fixture is the real journal, byte-exact (see PROVENANCE.json).
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest

from guard.adapters import vllm_campaign_lifecycle_sensor as campaign
from guard.adapters import vllm_fault_sensor as fault
from guard.adapters import vllm_lifecycle_release_catalog as catalog
from guard.adapters import vllm_termination_sensor as termination
from guard.executors import lifecycle_capture as capture
from guard.executors.lifecycle_capture import canonical_row, parse_recording, termination_observer_source

FIXTURE = Path(__file__).parent / 'fixtures' / 'lifecycle-campaign38-api-journal'
JOURNAL = FIXTURE / 'pid-1-31434.jsonl'


def _raw():
    raw = JOURNAL.read_bytes()
    provenance = json.loads((FIXTURE / 'PROVENANCE.json').read_bytes())
    assert hashlib.sha256(raw).hexdigest() == provenance['sha256'] and len(raw) == provenance['bytes']
    return raw


def _header(raw):
    return json.loads(raw.splitlines()[0])['payload']


def prepared_of(header):
    """The prepared manifest fields the parser binds the START header to (profile, session, settings, sensor)."""
    return {'profile': header['profile'], 'session': header['session'],
            'assets': {'settings.json': {'sha256': header['settings_sha256']},
                       'guard_lifecycle_sensor.py': {'sha256': header['sensor_sha256']}}}


def test_the_captured_38_api_journal_parses_with_its_termination_rows():
    raw = _raw()
    header = _header(raw)
    assert header['profile'] == campaign.CAMPAIGN_031_PROFILE
    rows, summary = parse_recording(raw, prepared_of(header))
    assert len(rows) == 415 and summary['recording_closed'] is True and summary['recording_end'] == 'PROCESS_EXIT'
    terminations = [row['payload'] for row in rows if row['event'] == 'TERMINATION']
    assert len(terminations) == 20
    assert {row['source_module'] for row in terminations} == {'observer.asgi'}
    # The member file's own bytes, not the composite named in the header.
    assert {row['source_sha256'] for row in terminations} == {campaign.TERMINATION23_SHA256}
    assert campaign.TERMINATION23_SHA256 != header['sensor_sha256']
    assert hashlib.sha256(Path(termination.__file__).read_bytes()).hexdigest() == campaign.TERMINATION23_SHA256
    selection = [row['payload']['phase'] for row in rows if row['event'] == 'SELECTION'
                 and row['payload']['point'] == 'InputProcessor.assign_request_id'
                 and 'request_selection' in row['payload']['metadata']]
    assert selection.count('CALL') == 8 and selection.count('RETURN') == 8
    assert {'vllm.v1.engine.async_llm', 'vllm.v1.engine.core_client', 'vllm.v1.engine.input_processor',
            'vllm.v1.executor.multiproc_executor'} <= set(summary['source_profile_modules'])


def _tampered_prefix(raw, source_sha256):
    """The journal up to its first TERMINATION row (a prefix keeps the hash chain), that row's source changed."""
    lines = raw.splitlines(keepends=True)
    index = next(i for i, line in enumerate(lines) if json.loads(line)['event'] == 'TERMINATION')
    row = json.loads(lines[index])
    if source_sha256 is not None:
        row = deepcopy(row)
        row['payload']['source_sha256'] = source_sha256
    return b''.join(lines[:index]) + canonical_row(row)


@pytest.mark.parametrize('label', ['header-composite', 'other', 'base-file'])
def test_any_other_observer_source_is_still_refused(label):
    raw = _raw()
    header = _header(raw)
    prepared = prepared_of(header)
    # Control: the untouched prefix (the real row) is accepted.
    rows, summary = parse_recording(_tampered_prefix(raw, None), prepared)
    assert rows[-1]['event'] == 'TERMINATION' and summary['recording_end'] is None
    value = {'header-composite': header['sensor_sha256'], 'other': 'f' * 64,
             'base-file': campaign.BASE8_SHA256}[label]
    with pytest.raises(ValueError, match='^TERMINATION_OBSERVER_SOURCE_INVALID$'):
        parse_recording(_tampered_prefix(raw, value), prepared)


def test_the_expected_observer_source_is_the_pinned_member_of_each_profile():
    header = {'sensor_sha256': 'a' * 64}
    for profile in campaign.PROFILES:
        assert campaign.FILES[profile]['guard_lifecycle_termination.py'] == campaign.TERMINATION23_SHA256
        assert termination_observer_source(profile, header) == campaign.TERMINATION23_SHA256
    for profile in catalog.CAMPAIGN_PROFILES:
        assert termination_observer_source(profile, header) == \
            catalog.campaign_files(profile)['guard_lifecycle_termination.py'] == campaign.TERMINATION23_SHA256
    assert termination_observer_source(fault.PROFILE, header) == fault.ASSETS['guard_termination.py']
    # Standalone /23 hashes the sensor file itself, which is the START header's file.
    assert termination_observer_source(termination.PROFILE, header) == 'a' * 64


def test_the_lifecycle_capture_reader_keeps_the_api_journal(monkeypatch):
    # The LIF-10 / shared-session reader (`capture`) parses with the same parser: pid 1 is captured.
    raw = _raw()
    header = _header(raw)
    context = header['context']

    def read(*args, **kwargs):
        return raw, {'owner': {'pod_uid': 'owned-pod', 'container_id': 'containerd://' + 'b' * 64,
                               'namespace_uid': 'owned-namespace', 'started_at': '2026-12-07T00:00:00Z'},
                     'owner_binding_verified': True, 'capture_sha256': hashlib.sha256(raw).hexdigest(),
                     'bytes': len(raw), 'file_identity': {'device': 10, 'inode': 1, 'size': len(raw),
                                                          'mtime_ns': len(raw), 'ctime_ns': len(raw)}}

    monkeypatch.setattr(capture, 'process_context', lambda *args, **kwargs: dict(context))
    path = f"/guard-lifecycle/data/{header['session']}/pid-{context['pid']}-{context['start_ticks']}.jsonl"
    value = capture.capture(None, {}, source={'container': 'owned-engine',
                                              'image': 'example.invalid/engine@sha256:' + 'a' * 64, 'path': path},
                            prepared=prepared_of(header), read_file=read, image_check=lambda *args: True)
    assert len(value['records']) == 415 and value['summary']['recording_end'] == 'PROCESS_EXIT'
    assert sum(row['event'] == 'TERMINATION' for row in value['records']) == 20
