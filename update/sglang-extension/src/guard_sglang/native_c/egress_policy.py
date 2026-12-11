"""Read native Pod/NetworkPolicy originals without inferring CNI enforcement."""
import re
from guard.models import canonical_json,sha256_hex
from guard.runtime.bounded import strict_json


def _text(value):return type(value) is str and 0<len(value)<=512


def _selector(selector,labels):
    if type(selector) is not dict or not set(selector)<={'matchLabels','matchExpressions'}:
        raise ValueError('C_EGRESS_SELECTOR_INVALID')
    fixed=selector.get('matchLabels',{});expressions=selector.get('matchExpressions',[])
    if (type(fixed) is not dict or any(not _text(k) or type(v) is not str for k,v in fixed.items())
            or type(expressions) is not list or len(expressions)>128):raise ValueError('C_EGRESS_SELECTOR_INVALID')
    matched=all(k in labels and labels[k]==v for k,v in fixed.items())
    for item in expressions:
        if (type(item) is not dict or not {'key','operator'}<=set(item)<={'key','operator','values'}
                or not _text(item['key']) or item['operator'] not in {'In','NotIn','Exists','DoesNotExist'}):
            raise ValueError('C_EGRESS_SELECTOR_INVALID')
        values=item.get('values',[]);op=item['operator'];key=item['key']
        if (type(values) is not list or len(values)>128 or any(type(v) is not str for v in values)
                or len(values)!=len(set(values)) or (op in {'In','NotIn'})!=bool(values)):
            raise ValueError('C_EGRESS_SELECTOR_INVALID')
        result={'In':key in labels and labels[key] in values,
            'NotIn':key not in labels or labels[key] not in values,
            'Exists':key in labels,'DoesNotExist':key not in labels}[op]
        matched=matched and result
    return matched


def _pod(raw,namespace,pod_uid):
    pod=strict_json(raw,limit=1024**2)
    if (type(pod) is not dict or pod.get('apiVersion')!='v1' or pod.get('kind')!='Pod'
            or type(pod.get('metadata')) is not dict or type(pod.get('spec')) is not dict):
        raise ValueError('C_EGRESS_NATIVE_POD_REQUIRED')
    m=pod['metadata'];labels=m.get('labels',{})
    if (m.get('namespace')!=namespace or m.get('uid')!=pod_uid or not _text(m.get('resourceVersion'))
            or type(labels) is not dict or any(not _text(k) or type(v) is not str for k,v in labels.items())
            or m.get('deletionTimestamp') is not None):raise ValueError('C_EGRESS_POD_BINDING_CHANGED')
    return pod


def review_policy_inventory(raw,pod_before,pod_after,*,namespace,pod_uid):
    """Bind complete API list to stable native Pod labels; revision is API-only."""
    if (type(namespace) is not str or re.fullmatch('[a-z0-9][a-z0-9-]{0,62}',namespace) is None
            or not _text(pod_uid)):raise ValueError('C_EGRESS_OWNED_NAMESPACE_REQUIRED')
    before=_pod(pod_before,namespace,pod_uid);after=_pod(pod_after,namespace,pod_uid)
    relevant=lambda p:{'uid':p['metadata']['uid'],'resourceVersion':p['metadata']['resourceVersion'],
        'labels':p['metadata'].get('labels',{}),'nodeName':p['spec'].get('nodeName')}
    if relevant(before)!=relevant(after):raise ValueError('C_EGRESS_POD_CHANGED_DURING_READ')
    value=strict_json(raw,limit=2*1024**2)
    if (type(value) is not dict or value.get('apiVersion')!='networking.k8s.io/v1'
            or value.get('kind')!='NetworkPolicyList' or type(value.get('metadata')) is not dict
            or not _text(value['metadata'].get('resourceVersion')) or value['metadata'].get('continue') not in (None,'')
            or (value['metadata'].get('remainingItemCount') is not None
                and (type(value['metadata']['remainingItemCount']) is not int or value['metadata']['remainingItemCount']!=0))
            or type(value.get('items')) is not list or len(value['items'])>4096):
        raise ValueError('C_EGRESS_COMPLETE_NATIVE_POLICY_LIST_REQUIRED')
    rows=[];uids=set();names=set()
    for policy in value['items']:
        if (type(policy) is not dict or policy.get('apiVersion')!='networking.k8s.io/v1'
                or policy.get('kind')!='NetworkPolicy' or type(policy.get('metadata')) is not dict
                or type(policy.get('spec')) is not dict):raise ValueError('C_EGRESS_NATIVE_POLICY_INVALID')
        meta,spec=policy['metadata'],policy['spec'];uid=meta.get('uid');name=meta.get('name')
        if (meta.get('namespace')!=namespace or not _text(uid) or not _text(name) or uid in uids or name in names
                or not _text(meta.get('resourceVersion')) or type(meta.get('generation')) is not int
                or meta['generation']<1 or meta.get('deletionTimestamp') is not None):
            raise ValueError('C_EGRESS_POLICY_IDENTITY_INVALID')
        uids.add(uid);names.add(name)
        selected=_selector(spec.get('podSelector'),before['metadata'].get('labels',{}))
        types=spec.get('policyTypes',['Ingress']+(['Egress'] if 'egress' in spec else []))
        if (type(types) is not list or not types or any(t not in {'Ingress','Egress'} for t in types)
                or len(types)!=len(set(types)) or 'egress' in spec and type(spec['egress']) is not list):
            raise ValueError('C_EGRESS_POLICY_TYPES_INVALID')
        rows.append({'policy_uid_sha256':sha256_hex(uid.encode()),'policy_name_sha256':sha256_hex(name.encode()),
            'api_resource_version':meta['resourceVersion'],'api_generation':meta['generation'],
            'spec_sha256':sha256_hex(canonical_json(spec)),'selects_pod_labels':selected,
            'declares_egress_scope':selected and 'Egress' in types,
            'declared_egress_rule_count':len(spec.get('egress',[]))})
    return {'schema':'guard-sglang-native-egress-policy-review/1',
        'raw_policy_list_sha256':sha256_hex(raw),'raw_pod_before_sha256':sha256_hex(pod_before),
        'raw_pod_after_sha256':sha256_hex(pod_after),'pod_uid_sha256':sha256_hex(pod_uid.encode()),
        'pod_api_resource_version':before['metadata']['resourceVersion'],
        'policy_list_api_resource_version':value['metadata']['resourceVersion'],'policies':rows,
        'complete_supplied_api_list_read':True,'api_egress_selection_observed':any(r['declares_egress_scope'] for r in rows),
        'api_revision_is_realized_CNI_revision':False,'flow_or_DNS_received':False,'PID_endpoint_join_verified':False,
        'API_source_authenticated':False,'actual_policy_enforcement_verified':False,'whole_check_verified':False}


def capture_policy_inventory(read,*,namespace,pod_name,pod_uid):
    """Use an existing authorized main read callback; preserve its exceptions."""
    if (not callable(read) or type(namespace) is not str or re.fullmatch('[a-z0-9][a-z0-9-]{0,62}',namespace) is None
            or type(pod_name) is not str or re.fullmatch('[a-z0-9][a-z0-9.-]{0,252}',pod_name) is None):
        raise ValueError('C_EGRESS_EXISTING_OWNED_READ_REQUIRED')
    pod_path='/api/v1/namespaces/'+namespace+'/pods/'+pod_name
    before=read(pod_path)
    # Validate before requesting a second resource; no discovery or retries.
    pod=_pod(before,namespace,pod_uid)
    if pod['metadata'].get('name')!=pod_name:raise ValueError('C_EGRESS_POD_NAME_CHANGED')
    original=read('/apis/networking.k8s.io/v1/namespaces/'+namespace+'/networkpolicies')
    after=read(pod_path)
    if _pod(after,namespace,pod_uid)['metadata'].get('name')!=pod_name:raise ValueError('C_EGRESS_POD_NAME_CHANGED')
    review=review_policy_inventory(original,before,after,namespace=namespace,pod_uid=pod_uid)
    return {'policy_list':original,'pod_before':before,'pod_after':after,'review':review}
