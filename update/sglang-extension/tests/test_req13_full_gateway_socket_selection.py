"""The full selected run observes HTTP/1.0 sockets without narrowing cases."""
import pytest
import hashlib
import http.server
import os
import threading
import types
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import urlsplit

from guard.models import canonical_json, sha256_hex
from guard_sglang.native_c.response_gateway_execution import ResponseGatewayBinding
from guard_sglang.native_c.response_gateway_probe import prepare_response_gateway_observer
from guard_sglang.native_c.role_probe import (build_program, original_probe_bytes, read_probe_receipt,
    PROBE_SHA256, _CONNECTION_SOCKET, _CLOSING_RESPONSE_SOCKET, _MONITOR_WITH_CONNECTION_SOCKET_SHA256)
from guard_sglang.native_c import role_probe_monitor
from guard.adapters import vllm_lifecycle_sensor
from test_native_c_response_gateway_probe import selection


@pytest.mark.parametrize('version', ['0.5.23', '0.5.22'])
@pytest.mark.parametrize('first_normal', [False, True])
def test_selected_gateway_socket_profile_keeps_original_case_scope(tmp_path, monkeypatch, version, first_normal):
    args, world = selection(tmp_path, version, gateway_only=first_normal)
    monkeypatch.setattr('guard.executors.kubernetes_response_content.route_target_bytes',
                        lambda _: canonical_json(args['route_target']))

    class Parent:
        def __init__(self, cfg, **kwargs):
            self.cfg = cfg
            self.first_normal_only = first_normal
            self._kubectl_runner = world.runner
            self._environ = {}
            self._expected_target_sha256 = 'a' * 64
            self._expected_route_target_sha256 = 'b' * 64

    parent = Parent({'route_target': 'owned-fixture'})
    binding = ResponseGatewayBinding(lambda *a: None)
    binding.wrap_parent(parent, check=args['check'], env=args['env'], policy=args['policy'],
                        plan=args['plan'], target=args['target'],
                        prepared={'attempt_id': args['attempt_id'], 'endpoint': args['endpoint']},
                        protocol_raw=args['protocol_raw'])
    descriptor = binding.descriptor
    assert descriptor['observe_closing_socket'] is True
    assert ('request_scope' in descriptor) is first_normal
    assert descriptor['request_count_or_body_changed'] is first_normal
    assert binding.selection.get('full_request_scope', False) is (not first_normal)
    assert descriptor == prepare_response_gateway_observer(**binding.selection)
    assert binding.program == build_program(descriptor['scope'], require_monitor=True,
                                            observe_closing_socket=True)
    assert sha256_hex(binding.program.encode()) != sha256_hex(
        build_program(descriptor['scope'], require_monitor=True).encode())
    assert 'safe_error' in descriptor['gateway_cases']
    assert not descriptor['whole_check_verified'] and not world.calls


@pytest.mark.parametrize('version', ['0.5.23', '0.5.22'])
def test_full_scope_requires_explicit_socket_observer(tmp_path, version):
    args, world = selection(tmp_path, version)
    with pytest.raises(ValueError, match='EXAMPLE_SELECTION_REQUIRED'):
        prepare_response_gateway_observer(**args, full_request_scope=True)
    assert not world.calls


@pytest.mark.parametrize('version', ['0.5.23', '0.5.22'])
def test_full_socket_observer_keeps_each_original_http10_response(version):
    # The explicit context is a local fixture, not proof of an actual issuer.
    context = {'pid': os.getpid(), 'start_ticks': 1, 'uid': 0, 'pid_namespace': 1,
               'time_namespace': 1, 'boot_sha256': 'a' * 64, 'time_offsets_sha256': 'b' * 64}
    base = SimpleNamespace(_context=lambda: context, code_digest=vllm_lifecycle_sensor.code_digest)
    source = Path(role_probe_monitor.__file__).read_bytes()
    assert hashlib.sha256(source).hexdigest() == _MONITOR_WITH_CONNECTION_SOCKET_SHA256
    source = source.replace(_CONNECTION_SOCKET, _CONNECTION_SOCKET + _CLOSING_RESPONSE_SOCKET, 1)
    monitor = types.ModuleType('_owned_full_socket_monitor')
    exec(compile(source, 'owned_full_socket_monitor', 'exec', dont_inherit=True), vars(monitor))

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.0'
        def log_message(self, *args):
            pass
        def do_GET(self):
            self.send_response(400 if self.path == '/safe-error' else 200)
            self.send_header('X-Request-ID', '1' * 32)
            self.send_header('Content-Length', '0')
            self.end_headers()

    server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f'http://127.0.0.1:{server.server_port}'
        scope = {'schema': 'guard-sglang-role-probe-scope/1', 'engine_version': version,
                 'environment_sha256': 'a' * 64, 'policy_sha256': 'b' * 64,
                 'plan_sha256': 'c' * 64, 'target_sha256': 'd' * 64, 'attempt_sha256': 'e' * 64}
        requests = [{'id': 'normal', 'method': 'GET', 'url': url + '/normal'},
                    {'id': 'safe-error', 'method': 'GET', 'url': url + '/safe-error'}]
        rows = monitor.run_original_batch(original_probe_bytes(), source_sha256=PROBE_SHA256,
            base=base, scope=scope, spec={'requests': requests, 'timeout': 2}, require_monitor=True)
    finally:
        server.shutdown()
        server.server_close()
        thread.join(2)
    assert [row['outcome'] for row in rows] == [200, 400]
    for row in rows:
        receipt = read_probe_receipt(row['sglang_auth_receipt'], scope)
        assert receipt['source_receipt_closed'] and not receipt['producer_authenticated']
        assert receipt['receipt']['header']['channel_kind'] == 'TCP'
        assert receipt['receipt']['header']['peer_endpoint_sha256'] == sha256_hex(
            canonical_json({'address': '127.0.0.1', 'port': urlsplit(url).port}))
