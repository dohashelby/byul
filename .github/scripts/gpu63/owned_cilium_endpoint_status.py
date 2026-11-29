"""Read two snapshots of one verified stock engine endpoint and its pinned local agent."""

import hashlib
from pathlib import Path
import time

from guard.executors import kubernetes_passive_egress_policy as cilium
from guard.models import utcnow
from guard.runtime.bounded import capture_pipes, strict_json
from guard.runtime.kubernetes_http import KubernetesBindingError
import stock_capture as stock


_READ_ERRORS = (AttributeError, KeyError, OSError, TypeError, ValueError, KubernetesBindingError)
_CAP = 262144


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _owner_matches(document, engine):
    metadata = document.get('metadata', {})
    owners = metadata.get('ownerReferences')
    return (document.get('kind') == 'CiliumEndpoint' and metadata.get('namespace') == engine['namespace']
            and metadata.get('name') == engine['pod'] and metadata.get('deletionTimestamp') is None
            and type(owners) is list and len(owners) == 1 and all(owners[0].get(k) == v for k, v in {
                'apiVersion': 'v1', 'kind': 'Pod', 'name': engine['pod'], 'uid': engine['pod_uid']}.items()))


def _agent_pod(cli, context, engine, capture):
    labels = ','.join(f'{k}={v}' for k, v in cilium._LABELS.items())
    reply = capture(['kubectl', '--kubeconfig', str(cli), f'--context={context}', '--request-timeout=6s', '-n', cilium._NAMESPACE,
        'get', 'pods', '-l', labels, '--field-selector', f'spec.nodeName={engine["node"]}', '-o', 'json'],
        timeout=8, env_extra={}, max_stdout_bytes=_CAP, max_stderr_bytes=4096)
    if reply['returncode'] != 0 or not reply['capture']['complete']:
        raise ValueError('PLT07_CILIUM_AGENT_DISCOVERY_UNAVAILABLE')
    items = strict_json(reply['stdout_bytes'], limit=_CAP)['items']
    eligible = [p for p in items if p['spec']['nodeName'] == engine['node']
                and p['metadata'].get('deletionTimestamp') is None and p['status']['phase'] == 'Running']
    if len(eligible) != 1:
        raise ValueError('PLT07_CILIUM_SINGLE_AGENT_POD_UNVERIFIED')
    return eligible[0]['metadata']['name']


def _resource_identity(binding):
    return {k: v for k, v in binding.items() if k != 'resource_version'}


def _api_policy_fields(document):
    policy = document['status'].get('policy')
    if type(policy) is not dict:
        return {'present': False}
    projection = {'present': True}
    for name in ('ingress', 'egress', 'realized'):
        row = policy.get(name)
        if type(row) is dict:
            projection[name] = {k: row[k] for k in ('enforcing', 'audit-mode', 'policy-enabled', 'policy-revision') if k in row}
    return projection


def collect_owned_endpoint_status(cli, env, target, export):
    engine = target['kubernetes']['engine']
    receipt = {'schema': 'byul-current-owned-cilium-endpoint/1', 'observations': [], 'command_gaps': [],
               'paired_product_executed': False, 'workload_test_requests_sent': 0,
               'paired_product_gap': 'PLT07_CURRENT_PAIRED_TARGETS_UNAVAILABLE',
               'planned_api_reads': 2, 'api_reads_sent': 0, 'agent_status_reads_sent': 0}
    context = target['kubernetes']['context']
    phase = 'agent_binding'

    def capture(argv, **kwargs):
        reply = capture_pipes(argv, **kwargs)
        meta = reply['capture']
        if reply['returncode'] != 0 or not meta['complete']:
            raw = reply.get('stderr_bytes', b'')
            # Preserve bounded kubectl diagnostics from these read-only commands.
            lines = raw.decode('utf-8', errors='replace').strip()[:1280]
            if any(word in lines.lower() for word in ('authorization:', 'bearer ', 'private key', 'client-key-data', 'token=')):
                lines = None
            receipt['command_gaps'].append({'phase': phase, 'returncode': reply['returncode'],
                'capture_complete': meta['complete'], 'stderr': lines, 'stderr_sha256': _sha(raw)})
        return reply

    try:
        name = _agent_pod(cli, context, engine, capture)
        agent = cilium.capture_cilium_agent_binding(target, env, pod=name, duration=30, runner=capture)
        target = {**target, 'cilium_agent': agent}
        transport = cilium.passive_egress_policy_transport(target, env, duration=55, runner=capture)
        receipt['agent'] = agent
        receipt['environment_file_sha256'] = _sha(stock.save(export, 'environment.json', env.model_dump(mode='json')).read_bytes())
        receipt['target_file_sha256'] = _sha(stock.save(export, 'target.json', target).read_bytes())
    except _READ_ERRORS as error:
        receipt['precondition_error'] = {'phase': phase, 'type': type(error).__name__, 'detail': str(error) or None}
        return receipt

    good_bindings = []
    for index in (1, 2):
        row = {'index': index, 'started_utc': utcnow().isoformat(), 'owner_stable': False}
        before, binding = None, None
        phase = 'owner_before'
        try:
            before = transport.snapshot()
            if cilium._agent_readback(transport, name) != agent:
                raise ValueError('PLT07_CILIUM_AGENT_PIN_CHANGED_BEFORE')
            phase = 'endpoint_api_get'
            receipt['api_reads_sent'] += 1
            reply = capture(['kubectl', '--kubeconfig', str(cli), f'--context={context}', '--request-timeout=6s',
                '-n', engine['namespace'], 'get', cilium._RESOURCE, engine['pod'], '-o', 'json'],
                timeout=8, env_extra={}, max_stdout_bytes=_CAP, max_stderr_bytes=4096)
            if reply['returncode'] != 0 or not reply['capture']['complete']:
                raise ValueError('PLT07_CILIUM_ENDPOINT_API_READ_FAILED')
            raw = reply['stdout_bytes']
            row['raw_api_sha256'], row['raw_api_bytes'] = _sha(raw), len(raw)
            document = strict_json(raw, limit=_CAP)
            if not _owner_matches(document, engine):
                raise ValueError('PLT07_CILIUM_ENDPOINT_POD_UID_UNVERIFIED')
            row['api_pod_uid_matches'] = True
            path = stock.save(export, f'cilium-endpoint-{index}.json', raw)
            row['raw_api_file'] = path.name
            row.update(endpoint_uid=document['metadata'].get('uid'), resource_version=document['metadata'].get('resourceVersion'),
                       api_endpoint_state=document['status'].get('state'), api_policy=_api_policy_fields(document))
            phase = 'endpoint_binding'
            binding = cilium._endpoint_binding(document, engine)
            row['endpoint_id'] = binding['id']
            phase = 'agent_endpoint_status'
            receipt['agent_status_reads_sent'] += 1
            row['agent_policy_status'] = cilium._reported_state(transport, agent, binding)
        except _READ_ERRORS as error:
            code = {'endpoint_binding': 'PLT07_CILIUM_ENDPOINT_BINDING_UNVERIFIED',
                    'agent_endpoint_status': 'PLT07_CILIUM_AGENT_STATUS_UNVERIFIED'}.get(phase)
            row['error'] = {'phase': phase, 'type': type(error).__name__, 'detail': str(error) or code}
        if before is not None:
            phase = 'owner_after'
            try:
                agent_after = cilium._agent_readback(transport, name)
                after = transport.snapshot()
                row['owner_stable'] = agent_after == agent and before == after and not transport.report()['cleanup_errors']
            except _READ_ERRORS as error:
                row['owner_after_error'] = {'type': type(error).__name__, 'detail': str(error) or None}
        if row['owner_stable'] and binding is not None:
            good_bindings.append(_resource_identity(binding))
        row['observed_utc'] = utcnow().isoformat()
        receipt['observations'].append(row)
        print('Cilium endpoint read', index, 'owner stable', row['owner_stable'], flush=True)
        if index == 1:
            time.sleep(1)
    receipt['same_endpoint_generation'] = len(good_bindings) == 2 and good_bindings[0] == good_bindings[1]
    receipt['agent_transport_cleanup_errors'] = transport.report()['cleanup_errors']
    return receipt
