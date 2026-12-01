"""Running/Unready lab route and cleanup contracts; all transports EXAMPLE."""
from copy import deepcopy
import io
import json
from pathlib import Path
import sys
import types

import pytest

from guard.adapters import sglang_initialization_control as control
from guard.models import canonical_json
from guard.runtime import candidate_startup_campaign as campaign
from guard.runtime.kubernetes_candidate_initialization import KubernetesCandidateInitializationHTTP, probe_source
from guard.runtime.engine_http import KubernetesHTTP, REQUEST_BINDING_PROFILE, KubernetesBindingError
from tests.test_sglang_initialization_delay import prepared, probe_packet, CONTEXT
from tests.test_sglang_graph_capture import inputs


@pytest.mark.parametrize('version', ['0.5.22', '0.5.23'])
@pytest.mark.parametrize('damage', [None, 'engine-owner', 'probe-unready', 'namespace'])
def test_startup_boundary_accepts_only_owned_unready_engine_with_ready_probe(tmp_path, monkeypatch, version, damage):
    _, private, receipt = prepared(version)
    env, target, _, fallback, calls = inputs(tmp_path, version)
    target['lab'] = True
    monkeypatch.setattr(control, 'read_key', lambda path: private[path.name])
    strategy = control.contract(env, receipt, tmp_path / 'candidate-session.json')
    http_calls = []
    def runner(argv, **kwargs):
        if 'exec' in argv and 'input_bytes' in kwargs:
            spec = json.loads(kwargs['input_bytes'])
            requests = spec['requests']
            assert len(requests) == 3 and argv[-4:-2] == ['-S', '-c']
            phase = requests[0]['id'].split('-')[1]
            token = requests[-1]['body']['rid'].split('-')[-2]
            http_calls.append(phase)
            packet = probe_packet(phase, token, requests[-1]['body']['model'])
            return {'returncode': 0, 'stdout_bytes': canonical_json(packet), 'stderr_bytes': b'EXAMPLE-private', 'capture': {'complete': True}}
        result = fallback(argv, **kwargs)
        if 'get' in argv:
            value = json.loads(result['stdout_bytes'])
            if 'engine-pod' in argv:
                value['status']['containerStatuses'][0]['ready'] = False
                value['status']['conditions'][0]['status'] = 'False'
                if damage == 'engine-owner': value['metadata']['uid'] = 'replacement'
            if 'probe-pod' in argv and damage == 'probe-unready': value['status']['containerStatuses'][0]['ready'] = False
            if 'namespaces' in argv and damage == 'namespace':
                (value['items'][0] if value.get('kind') == 'List' else value)['metadata']['uid'] = 'replacement'
            result['stdout_bytes'] = canonical_json(value)
        return result
    transport = KubernetesCandidateInitializationHTTP(target, env, strategy=strategy['http'], runner=runner)
    if damage:
        with pytest.raises(KubernetesBindingError): transport.perform('before', 'a' * 32)
        assert not http_calls and not transport.rows
    else:
        result = transport.perform('before', 'a' * 32)
        assert result['engine_readiness_before'] == {'pod_ready': False, 'container_ready': False}
        assert result['http'][-1]['normal_shape_verified'] and not result['actual_service_admission_verified']
        assert http_calls == ['before'] and transport.report()['actual_worker_prepared_verified'] is False
        # The ordinary transport still requires Ready even for this same owned Pod.
        ordinary = KubernetesHTTP(target, env, duration=60, profile=REQUEST_BINDING_PROFILE, runner=runner)
        with pytest.raises(KubernetesBindingError): ordinary._verify()
        assert 'EXAMPLE-private' not in repr(transport.report())


def test_startup_selection_does_not_accept_an_ordinary_target(tmp_path):
    env, target = inputs(tmp_path, '0.5.23')[:2]
    target['lab'] = False
    with pytest.raises(KubernetesBindingError):
        KubernetesCandidateInitializationHTTP(target, env, strategy={'requests': lambda *a: [], 'responses': lambda *a: {}})


@pytest.mark.parametrize('failure', [None, 'preflight', 'before', 'during', 'release', 'after', 'capture'])
def test_campaign_always_attempts_release_and_does_not_promote_mock_results(monkeypatch, failure):
    calls, tick = [], [0]
    strategy = {'http': {}, 'delay': {'inspect': {'action': 'inspect'}, 'release': {'action': 'release'}},
        'collection': {c: {'component': c} for c in ('stages', 'admission', 'delay')}}
    def verify(*args, **kwargs):
        calls.append('verify')
        if failure == 'preflight': raise ValueError('EXAMPLE-private')
    def collect(transport, strategy, **kwargs):
        calls.append('capture-' + strategy['component'])
        if failure == 'capture' and strategy['component'] == 'admission': raise ValueError('EXAMPLE-private')
        return {'projection': {}, 'runtime_qualified': False}
    monkeypatch.setattr(campaign, 'verify_sources', verify)
    monkeypatch.setattr(campaign, 'collect', collect)
    class Transport:
        base = types.SimpleNamespace(clock=lambda: tick[0], deadline=10)
        process_observation_origin = 'EXAMPLE'
        def perform(self, phase, token):
            calls.append(phase)
            if failure == phase: raise ValueError('EXAMPLE-private')
            return {'phase': phase}
        def control(self, strategy, **kwargs):
            calls.append(strategy['action'])
            if failure == 'release' and strategy['action'] == 'release': raise ValueError('EXAMPLE-private')
            return {'projection': {'hold': {'EXAMPLE': True}}}
        def startup(self): return {'engine_readiness': {'pod_ready': True, 'container_ready': True}}
    result = campaign.run(Transport(), strategy, target={}, sleep=lambda seconds: tick.__setitem__(0, tick[0] + seconds))
    assert calls.count('release') == 1 and result['release_attempted'] is True
    assert result['data_origin'] == 'EXAMPLE' and result['runtime_qualified'] is False and result['gpu_execution'] is False
    assert result['actual_service_admission_verified'] is False and result['is_product_evidence_or_report'] is False
    assert result['gaps'] and 'EXAMPLE-private' not in repr(result)
    if failure == 'capture': assert 'admission' not in result['captures']


def test_probe_runs_two_bounded_http_batches_and_a_separate_tcp_connect(monkeypatch):
    # Execute only the standalone wrapper with virtual socket/process/clock and
    # a substitute collector; no real HTTP request, engine or Linux claim.
    from guard.runtime import kubernetes_candidate_initialization as transport
    template = (Path(transport.__file__).parent / 'assets/startup_admission_probe_v1.py.txt').read_text(encoding='utf-8')
    stream = "def _prepare(rows, timeout):\n    assert 1 <= len(rows) <= 2\ndef _connect_outcome(e): return 'refused'\ndef collect(rows, timeout):\n    assert 1 <= len(rows) <= 2\n    return [{'id': r['id']} for r in rows]\n"
    module = types.ModuleType('_EXAMPLE_standalone_probe')
    exec(compile(template.replace('__GUARD_STREAM_SOURCE__', repr(stream)), 'EXAMPLE-probe', 'exec'), vars(module))
    rows = [{'id': str(i), 'url': 'http://127.0.0.1:8000/test'} for i in range(3)]
    monkeypatch.setattr(sys, 'stdin', types.SimpleNamespace(buffer=io.BytesIO(canonical_json({'requests': rows, 'timeout': 1}))))
    monkeypatch.setattr(sys, 'platform', 'linux')
    module.context = lambda pid: deepcopy(CONTEXT)
    class Connection:
        def __enter__(self): return self
        def __exit__(self, *args): pass
    connects = []
    monkeypatch.setattr(module.socket, 'create_connection', lambda addr, **kw: connects.append(addr) or Connection())
    packet = module.run()
    assert connects == [('127.0.0.1', 8000)] and packet['tcp']['outcome'] == 'connected'
    assert [[r['id'] for r in b['responses']] for b in packet['batches']] == [['0', '1'], ['2']]
    assert packet['schema'] == 'guard-startup-admission-probe/1'
    compile(probe_source(), 'EXAMPLE-whole-probe-with-real-pinned-stream-source', 'exec')
