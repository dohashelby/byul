"""Existing authorized API originals only; never start or query a flow peer.

A ready Pod or ready endpoint is not an enabled flow/DNS API, a realized
policy revision, a received event or independent delivery evidence.
"""
import ipaddress
import re
from guard.models import sha256_hex
from guard.runtime.bounded import strict_json
from .egress_inputs import probe_flow_inventory


def _pod_inventory(raw, *, namespace, engine_node):
    inventory = probe_flow_inventory(raw,engine_node=engine_node)
    value = strict_json(raw,limit=2*1024**2);seen=set()
    for pod in value['items']:
        meta=pod.get('metadata');uid=meta.get('uid') if type(meta) is dict else None
        if (type(meta) is not dict or meta.get('namespace')!=namespace
                or type(uid) is not str or not 0<len(uid)<=128 or uid in seen):
            raise ValueError('C_EGRESS_RELAY_NAMESPACE_PODLIST_CHANGED')
        seen.add(uid)
    return inventory


def probe_relay_source_support(pod_list_raw, endpoint_raw, *, namespace, service_name, engine_node):
    if any(type(v) is not str or re.fullmatch('[a-z0-9][a-z0-9-]{0,62}',v) is None
            for v in (namespace, service_name)):
        raise ValueError('C_EGRESS_RELAY_EXISTING_SOURCE_REQUIRED')
    inventory = _pod_inventory(pod_list_raw, namespace=namespace, engine_node=engine_node)
    value = strict_json(endpoint_raw, limit=1024**2)
    if (type(value) is not dict or value.get('apiVersion') != 'v1' or value.get('kind') != 'Endpoints'
            or type(value.get('metadata')) is not dict or type(value.get('subsets',[])) is not list
            or len(value.get('subsets',[])) > 128): raise ValueError('C_EGRESS_RELAY_NATIVE_ENDPOINT_REQUIRED')
    metadata = value['metadata']
    if (metadata.get('namespace') != namespace or metadata.get('name') != service_name
            or any(type(metadata.get(k)) is not str or not 0 < len(metadata[k]) <= 128 for k in ('uid','resourceVersion'))
            or metadata.get('deletionTimestamp') is not None): raise ValueError('C_EGRESS_RELAY_ENDPOINT_IDENTITY_CHANGED')
    relay = {p['pod_uid_sha256'] for p in inventory['candidates'] if p['kind'] == 'hubble-relay' and p['namespace'] == namespace}
    candidates = []; ready_count = unready_count = 0; seen = set()
    for subset in value.get('subsets',[]):
        if (type(subset) is not dict or not set(subset) <= {'addresses','notReadyAddresses','ports'}
                or any(type(subset.get(k,[])) is not list for k in ('addresses','notReadyAddresses','ports'))
                or len(subset.get('ports',[])) > 128): raise ValueError('C_EGRESS_RELAY_SUBSET_INVALID')
        ready_count += len(subset.get('addresses',[])); unready_count += len(subset.get('notReadyAddresses',[]))
        if ready_count + unready_count > 4096: raise ValueError('C_EGRESS_RELAY_ADDRESS_BOUND')
        ports = []
        for port in subset.get('ports',[]):
            if (type(port) is not dict or type(port.get('port')) is not int or not 0 < port['port'] <= 65535
                    or type(port.get('protocol','TCP')) is not str or port.get('protocol','TCP') not in {'TCP','UDP','SCTP'}): raise ValueError('C_EGRESS_RELAY_NATIVE_PORT_INVALID')
            if port.get('protocol','TCP') == 'TCP': ports.append(port['port'])
        for address in subset.get('notReadyAddresses',[]):
            if type(address) is not dict or type(address.get('ip')) is not str:raise ValueError('C_EGRESS_RELAY_NATIVE_ADDRESS_INVALID')
            try:ipaddress.ip_address(address['ip'])
            except ValueError:raise ValueError('C_EGRESS_RELAY_NATIVE_ADDRESS_INVALID') from None
        for address in subset.get('addresses',[]):
            if type(address) is not dict or type(address.get('ip')) is not str: raise ValueError('C_EGRESS_RELAY_NATIVE_ADDRESS_INVALID')
            try: ipaddress.ip_address(address['ip'])
            except ValueError: raise ValueError('C_EGRESS_RELAY_NATIVE_ADDRESS_INVALID') from None
            target = address.get('targetRef')
            if (type(target) is not dict or target.get('kind') != 'Pod' or target.get('namespace') != namespace
                    or type(target.get('uid')) is not str or sha256_hex(target['uid'].encode()) not in relay): continue
            for port in ports:
                endpoint = (sha256_hex(address['ip'].encode()), port, sha256_hex(target['uid'].encode()))
                if endpoint in seen: raise ValueError('C_EGRESS_RELAY_DUPLICATE_ENDPOINT')
                seen.add(endpoint); candidates.append({'address_sha256': endpoint[0], 'port': port,
                    'relay_pod_uid_sha256': endpoint[2], 'transport': 'TCP_CANDIDATE_ONLY'})
    state = ('BOUND_READY_ENDPOINT_CANDIDATE' if candidates else
        'READY_ENDPOINT_SOURCE_UNBOUND' if ready_count else 'NO_READY_ENDPOINT_IN_SUPPLIED_OBJECT')
    return {'schema':'guard-sglang-egress-relay-support/1','pod_inventory':inventory,
        'endpoint_original_sha256':sha256_hex(endpoint_raw),'endpoint_uid_sha256':sha256_hex(metadata['uid'].encode()),
        'endpoint_api_resource_version':metadata['resourceVersion'],'ready_address_count':ready_count,
        'unready_address_count':unready_count,'candidates':candidates,'selected_relay_support_state':state,
        'actual_flow_channel_available':None,'actual_flow_or_DNS_received':False,'decoder_selected':False,
        'realized_CNI_policy_revision_verified':False,'service_and_endpoint_authority_verified':False,
        'independent_sink_verified':False,'other_flow_sources_probed':False,'whole_check_verified':False}


def capture_relay_source_support(read, *, namespace, service_name, engine_node):
    """Three existing namespace-scoped reads, no discovery, retries or traffic.

    Main must approve this read callback/account/scope before invoking it.
    Callback exceptions remain unchanged; read failure is never absence.
    """
    if not callable(read) or any(type(v) is not str or re.fullmatch('[a-z0-9][a-z0-9-]{0,62}',v) is None
            for v in (namespace,service_name)): raise ValueError('C_EGRESS_RELAY_EXISTING_SOURCE_REQUIRED')
    pod_path = '/api/v1/namespaces/' + namespace + '/pods'
    before = read(pod_path)
    _pod_inventory(before,namespace=namespace,engine_node=engine_node) # Reject partial/other-scope list before the next read.
    endpoint = read('/api/v1/namespaces/' + namespace + '/endpoints/' + service_name)
    after = read(pod_path)
    first = probe_relay_source_support(before,endpoint,namespace=namespace,service_name=service_name,engine_node=engine_node)
    second = probe_relay_source_support(after,endpoint,namespace=namespace,service_name=service_name,engine_node=engine_node)
    if first['pod_inventory']['candidates'] != second['pod_inventory']['candidates']:
        raise ValueError('C_EGRESS_RELAY_SOURCE_CHANGED_DURING_READ')
    return {**second,'pod_before_original_sha256':sha256_hex(before),'pod_after_original_sha256':sha256_hex(after),
        'source_candidates_stable_across_supplied_reads':True,'API_reader_authenticated':False}


def recipe_files():
    from pathlib import Path
    from . import egress_inputs,trial_scope
    return {Path(__file__),Path(egress_inputs.__file__),Path(trial_scope.__file__)}
