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
            or not value['metadata']['resourceVersion']
            or value['metadata'].get('continue') not in (None,'')
            or (value['metadata'].get('remainingItemCount') is not None
                and (type(value['metadata']['remainingItemCount']) is not int or value['metadata']['remainingItemCount']!=0))
            or type(value.get('items')) is not list or len(value['items'])>4096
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
    if (not policy.hash_ok() or type(values) is not dict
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


def prepare_egress_inputs_from_inventory(*,check,env,target,policy,plan,attempt_id,session,
        flow_inventory_raw,flow_inventory_sha256,comparisons):
    """Bind supplied native PodList bytes to this selected input preparation.

    Reuse the original probe and preparer. A projected support DTO alone cannot
    establish which node was used when its on_engine_node flags were computed.
    No API, traffic, sender/decoder bootstrap or credential operation is run.
    """
    _scope(env)
    if (check.id!='PLT-07' or check.executor!='boundary_egress'
            or not plan.hash_ok() or not policy.hash_ok() or plan.inputs.policy!=policy.ref()
            or plan.inputs.pack!=policy.pack or env.ref() not in plan.inputs.environments
            or not plan.item(check.id).selected or plan.item(check.id).check_revision!=check.revision
            or plan.item(check.id).executor!=check.executor
            or type(attempt_id) is not str or re.fullmatch('[A-Za-z0-9_.:-]{1,128}',attempt_id) is None
            or type(flow_inventory_raw) is not bytes or not 0<len(flow_inventory_raw)<=2*1024**2
            or type(flow_inventory_sha256) is not str or re.fullmatch('[0-9a-f]{64}',flow_inventory_sha256) is None
            or sha256_hex(flow_inventory_raw)!=flow_inventory_sha256):
        raise ValueError('C_EGRESS_SELECTED_NATIVE_INVENTORY_REQUIRED')
    validate_target(target,env)
    engine_node=target['kubernetes']['engine']['node']
    probe=probe_flow_inventory(flow_inventory_raw,engine_node=engine_node)
    # This optional artifact path carries native metadata only, never an
    # arbitrary object smuggled through a Pod namespace field.
    if (not 0<len(probe['resource_version'])<=128 or any(type(c.get('namespace')) is not str
            or re.fullmatch('[a-z0-9][a-z0-9-]{0,62}',c['namespace']) is None for c in probe['candidates'])):
        raise ValueError('C_EGRESS_SELECTED_NATIVE_INVENTORY_REQUIRED')
    prepared=prepare_egress_inputs(env=env,target=target,policy=policy,session=session,
        flow_probe=probe,comparisons=comparisons)
    scope={'check_id':check.id,'check_revision':check.revision,'plan_ref':plan.ref().model_dump(mode='json'),
        'environment_ref':env.ref().model_dump(mode='json'),'policy_ref':policy.ref().model_dump(mode='json'),
        'attempt_id':attempt_id,'session':session,'target_sha256':prepared['target_sha256'],
        'engine_node_sha256':sha256_hex(engine_node.encode()),'inventory_original_sha256':flow_inventory_sha256}
    return {'schema':'guard-sglang-selected-native-egress-inputs/1','scope':scope,
        'scope_sha256':sha256_hex(canonical_json(scope)),'preparation':prepared,'inventory_probe':probe,
        'supplied_native_inventory_bytes_replayed':True,'source_node_selection_bound':True,
        'actual_inventory_producer_authenticated':False,'actual_flow_or_DNS_received':False,
        'actual_realized_policy_revision_verified':False,'traffic_sent':False,
        'actual_permission_or_enforcement_verified':False,'whole_check_verified':False}


INVENTORY_ARTIFACT='sglang-selected-egress-inventory-inputs.json'


def attach_egress_inventory_inputs(draft,*,workdir,**selection):
    """Append only replayable input metadata; original observations stay intact."""
    from pathlib import Path
    from guard.executors.base import DraftArtifact
    from .log_collection import prepare_log_outputs,publish_log_original
    if any(a.name==INVENTORY_ARTIFACT for a in draft.artifacts):
        raise ValueError('C_EGRESS_NATIVE_INPUTS_ALREADY_ATTACHED')
    prepared=prepare_egress_inputs_from_inventory(**selection)
    body=canonical_json(prepared)
    if len(body)>2*1024**2:raise ValueError('C_EGRESS_NATIVE_INPUT_ARTIFACT_LIMIT')
    path=prepare_log_outputs(workdir,[INVENTORY_ARTIFACT])[INVENTORY_ARTIFACT]
    publish_log_original(path,body)
    draft.artifacts.append(DraftArtifact(name=INVENTORY_ARTIFACT,path=Path(path),
        collector='sglang-selected-native-egress-inputs/1'))
    return draft


def review_egress_inventory_input_report(store,report_ref,evidence_ref,*,target,
        flow_inventory_raw,flow_inventory_sha256):
    """Replay the same input supplement on original Guard objects, not traffic."""
    from guard.store.packs import get_pack
    from .field_originals import _original,_report_graph,_reader_for_report,_result_for_report,original_functional_verdict
    report,plan,result_rows=_report_graph(store,report_ref)
    evd=_reader_for_report(store,report,plan,evidence_ref)
    if evd.check_id!='PLT-07':raise ValueError('C_EGRESS_NATIVE_INPUT_REPORT_CHECK_CHANGED')
    result=_result_for_report(report,result_rows,evd)
    raw,artifact=_original(store,evd,INVENTORY_ARTIFACT,2*1024**2)
    packet=strict_json(raw,limit=2*1024**2)
    if (type(packet) is not dict or packet.get('schema')!='guard-sglang-selected-native-egress-inputs/1'
            or type(packet.get('preparation')) is not dict):
        raise ValueError('C_EGRESS_NATIVE_INPUT_REPORT_CHANGED')
    try:
        expected=prepare_egress_inputs_from_inventory(check=get_pack(store,plan.inputs.pack).checks['PLT-07'],
            env=store.resolve(evd.environment),target=target,policy=store.resolve(plan.inputs.policy),plan=plan,
            attempt_id=evd.execution.attempt_id,session=packet['preparation']['session'],
            flow_inventory_raw=flow_inventory_raw,flow_inventory_sha256=flow_inventory_sha256,
            comparisons=packet['preparation']['normal_comparisons'])
    except (KeyError,TypeError):
        raise ValueError('C_EGRESS_NATIVE_INPUT_REPORT_CHANGED') from None
    if packet!=expected:raise ValueError('C_EGRESS_NATIVE_INPUT_REPORT_CHANGED')
    return {'schema':'guard-sglang-egress-inventory-input-report/1',
        'source_report_ref':report.ref().model_dump(mode='json'),
        'evidence_ref':evd.ref().model_dump(mode='json'),
        'original_result_ref':result.ref().model_dump(mode='json'),
        'original_security_verdict':result.verdicts.security.value,
        'original_functional_verdict':original_functional_verdict(result),
        'input_artifact_sha256':artifact.sha256,'selected_input_metadata_replayed':True,
        'scope_sha256':expected['scope_sha256'],'inventory_original_sha256':flow_inventory_sha256,
        'original_objects_and_verdicts_unchanged':True,'official_report':False,
        'actual_inventory_producer_authenticated':False,'actual_flow_or_DNS_received':False,
        'actual_permission_or_enforcement_verified':False,'whole_check_verified':False}
