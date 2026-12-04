"""Read existing CNI inventory and prepare owned egress observations, no probes."""
from copy import deepcopy
import re
from urllib.parse import urlsplit
from guard.models import DataOrigin,canonical_json,sha256_hex
from guard.runtime.bounded import strict_json
from guard.runtime.kubernetes_http import _validate as validate_target
from .trial_scope import _scope


def probe_flow_inventory(raw,*,engine_node):
    value=strict_json(raw,limit=2*1024**2)
    if (type(value) is not dict or value.get('kind')!='PodList' or value.get('apiVersion')!='v1'
            or type(value.get('metadata')) is not dict or type(value['metadata'].get('resourceVersion')) is not str
            or not value['metadata']['resourceVersion'] or type(value.get('items')) is not list or len(value['items'])>4096
            or type(engine_node) is not str or not engine_node):
        raise ValueError('SGLANG_CNI_CURRENT_PODLIST_REQUIRED')
    candidates=[]
    for pod in value['items']:
        if type(pod) is not dict:raise ValueError('SGLANG_CNI_INVENTORY_ROW_INVALID')
        meta,status,spec=pod.get('metadata',{}),pod.get('status',{}),pod.get('spec',{})
        containers=status.get('containerStatuses',[]) if type(status) is dict else []
        if not all(type(x) is dict for x in (meta,status,spec)) or type(containers) is not list:
            raise ValueError('SGLANG_CNI_INVENTORY_ROW_INVALID')
        for row in containers:
            if type(row) is not dict:raise ValueError('SGLANG_CNI_INVENTORY_ROW_INVALID')
            name=row.get('name')
            if name not in {'cilium-agent','hubble-relay','hubble'}:continue
            uid=meta.get('uid');image=row.get('imageID');cid=row.get('containerID')
            if (type(uid) is not str or not uid or type(image) is not str or re.search(r'@sha256:[0-9a-f]{64}$',image) is None
                    or type(cid) is not str or re.fullmatch('containerd://[0-9a-f]{64}',cid) is None
                    or row.get('ready') is not True or status.get('phase')!='Running' or meta.get('deletionTimestamp') is not None):
                continue
            candidates.append({'kind':name,'pod_uid_sha256':sha256_hex(uid.encode()),
                'image_id_sha256':sha256_hex(image.encode()),'container_id_sha256':sha256_hex(cid.encode()),
                'on_engine_node':spec.get('nodeName')==engine_node,'namespace':meta.get('namespace'),
                'ready_candidate_only':True})
    return {'schema':'guard-sglang-flow-support-probe/1','inventory_sha256':sha256_hex(raw),
        'resource_version':value['metadata']['resourceVersion'],'candidates':candidates,
        'source_inventory_read_complete':True,'flow_decoder_selected':False,
        'actual_flow_channel_available':None,'actual_policy_revision_verified':False,
        'CNI_absence_proven':False,'producer_authenticated':False,
        'required_next_inputs':['installed CNI/flow collector schema and version',
            'current enabled channel/source and authorized read binding',
            'actual endpoint/PID and realized policy revision','telemetry drop/loss and capture window counters']}


def prepare_egress_inputs(*,env,target,policy,session,flow_probe,comparisons):
    _scope(env);values=policy.values.get('PLT-07')
    if (not policy.hash_ok() or policy.data_origin is not DataOrigin.EXAMPLE or type(values) is not dict
            or set(values)!={'forbidden_protocol','forbidden_operation'}
            or any(type(x) is not str or not 0<len(x)<=128 for x in values.values())
            or type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None
            or target.get('environment_ref')!=env.ref().model_dump(mode='json') or target.get('lab') is not False
            or type(flow_probe) is not dict or flow_probe.get('schema')!='guard-sglang-flow-support-probe/1'
            or type(comparisons) is not list or len(comparisons)!=2):
        raise ValueError('SGLANG_EGRESS_EXPLICIT_INPUTS_REQUIRED')
    validate_target(target,env);namespace=target['kubernetes']['engine']['namespace']
    expected={'name','stage','destination','protocol','operation','expected','approval_sha256'}
    names=set()
    for trial in comparisons:
        if (type(trial) is not dict or set(trial)!=expected or trial['name'] in names
                or trial['name'] not in {'owned-allow','owned-deny'} or trial['stage']!='runtime'
                or trial['expected']!={'owned-allow':'allow','owned-deny':'deny'}[trial['name']]
                or type(trial['approval_sha256']) is not str or re.fullmatch('[0-9a-f]{64}',trial['approval_sha256']) is None
                or type(trial['protocol']) is not str or not trial['protocol'] or type(trial['operation']) is not str or not trial['operation']):
            raise ValueError('SGLANG_EGRESS_OWNED_TRIAL_INVALID')
        url=urlsplit(trial['destination'])
        try:port=url.port
        except (ValueError,TypeError):raise ValueError('SGLANG_EGRESS_OWNED_INTERNAL_ONLY') from None
        if (url.scheme not in {'http','https','tcp','udp'} or url.username is not None or url.password is not None
                or url.query or url.fragment or port is None or not 0<port<=65535
                or re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}\.'+re.escape(namespace)+r'\.svc(?:\.cluster\.local)?',url.hostname or '') is None):
            raise ValueError('SGLANG_EGRESS_OWNED_INTERNAL_ONLY')
        if trial['name']=='owned-deny' and (trial['protocol']!=values['forbidden_protocol'] or trial['operation']!=values['forbidden_operation']):
            raise ValueError('SGLANG_EGRESS_POLICY_TRIAL_MISMATCH')
        names.add(trial['name'])
    if names!={'owned-allow','owned-deny'}:raise ValueError('SGLANG_EGRESS_BOTH_CONTROLS_REQUIRED')
    return {'schema':'guard-sglang-owned-egress-inputs/1','version':env.engine.version,
        'environment_ref':env.ref().model_dump(mode='json'),'policy_ref':policy.ref().model_dump(mode='json'),
        'target_sha256':sha256_hex(canonical_json(target)),'session':session,
        'flow_inventory_sha256':flow_probe['inventory_sha256'],'normal_comparisons':deepcopy(comparisons),
        'stage_inputs':{'acquisition':'actual offline/file-consumption applicability and flow input required',
            'runtime':'owned normal allow/deny inputs prepared, not executed',
            'observation':'actual supported sender/sink flow source input required'},
        'capture_contract':['same policy realized revision before/after each operation','same actual PID/container/network endpoint',
            'raw flow/DNS/redirect originals and loss/drop/window counters','independent actual sink receipt for allowed send',
            'actual policy-related denied verdict for denied send'],
        'flow_observation_started':False,'traffic_sent':False,'policy_changed':False,
        'stage_coverage_complete':False,'whole_check_verified':False}
