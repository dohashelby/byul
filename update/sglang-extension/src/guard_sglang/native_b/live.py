"""Source/asset/target preflight and final candidate-native capture binding.

Transport supplies independently inspected target fingerprints and executes
these frozen readers. This module performs no Kubernetes or engine operation.
It preserves declared qualification and never authenticates its own envelope.
"""
from copy import deepcopy
from functools import partial

from guard.models import canonical_json,sha256_hex

from .collection import recording_capture_contract
from .inventory import session_source_inventory_contract
from .recording import _hash

ASSET_TEMPLATE_SHA256='43f1a30396b520381a43268f5a4b63c5d57d3629d32b983199e15f5507fb77db'
ASSET_SCHEMA='guard-sglang-native-session-assets/1'


def live_capture_contract(receipt,*,reader_template,asset_inventory_template,environment_ref,target_sha256,binding_sha256,
                          data_origin='DECLARED'):
    if (type(environment_ref) is not dict or set(environment_ref)!={'id','kind','revision','sha256'}
            or any(type(environment_ref[k]) is not str or not environment_ref[k] for k in ('id','kind'))
            or type(environment_ref['revision']) is not int or environment_ref['revision']<1
            or not _hash(environment_ref['sha256']) or not _hash(target_sha256) or not _hash(binding_sha256)):
        raise ValueError('SGLANG_NATIVE_LIVE_EXPECTED_BINDING_INVALID')
    if type(data_origin) is not str or data_origin not in ('DECLARED','EXAMPLE'):
        raise ValueError('SGLANG_NATIVE_LIVE_ORIGIN_UNQUALIFIED')
    if type(asset_inventory_template) is not bytes or sha256_hex(asset_inventory_template)!=ASSET_TEMPLATE_SHA256:
        raise ValueError('SGLANG_NATIVE_LIVE_ASSET_READER_UNVERIFIED')
    frame=recording_capture_contract(receipt,reader_template=reader_template,action='read')
    sources=session_source_inventory_contract(receipt)
    expected={**receipt['assets'],**receipt['private_files']}
    asset_source=asset_inventory_template.decode('utf-8')
    for token,value in {'__GUARD_FILES__':tuple(sorted(expected)),
            '__GUARD_PRIVATE_FILES__':tuple(sorted(receipt['private_files'])),'__GUARD_INVENTORY_SCHEMA__':ASSET_SCHEMA}.items():
        if asset_source.count(token)!=1:raise ValueError('SGLANG_NATIVE_LIVE_ASSET_TEMPLATE_INVALID')
        asset_source=asset_source.replace(token,repr(value))
    settings={'environment_ref':deepcopy(environment_ref),'target_sha256':target_sha256,
        'binding_sha256':binding_sha256,'receipt_sha256':sha256_hex(canonical_json(receipt)),
        'expected_assets':deepcopy(expected),'data_origin':data_origin,
        'source_inventory_reader_sha256':sources['reader_source_sha256'],
        'asset_inventory_reader_sha256':sha256_hex(asset_source.encode())}
    return {'schema':'guard-sglang-live-native-capture-recipe/1','frame':frame,'source_inventory':sources,
        'asset_inventory':{'reader_source':asset_source,'reader_source_sha256':sha256_hex(asset_source.encode()),
            'schema':ASSET_SCHEMA},'expected':settings,
        'preflight':partial(_preflight,settings=settings,sources=sources),
        'project':partial(_project,settings=settings,sources=sources,frame=frame),
        'execution_order':['inspect_target_before','source_before','assets_before','preflight',
            'read_sealed_recordings','source_after','assets_after','inspect_target_after','finalize_transport','project'],
        'source_and_asset_template_hashes':[frame['template_sha256'],ASSET_TEMPLATE_SHA256],
        'producer_authenticated':False,'whole_scope_complete':False}


def _assets(packet,expected):
    if (type(packet) is not dict or set(packet)!={'schema','assets','mountinfo_sha256','producer_authenticated'}
            or packet['schema']!=ASSET_SCHEMA or packet['producer_authenticated'] is not False
            or not _hash(packet['mountinfo_sha256']) or type(packet['assets']) is not dict
            or set(packet['assets'])!=set(expected)):
        raise ValueError('SGLANG_NATIVE_LIVE_ASSET_INVENTORY_INVALID')
    match=True
    for name,wanted in expected.items():
        row=packet['assets'][name]
        if (type(row) is not dict or set(row)!={'sha256','bytes','mount_readonly'} or not _hash(row['sha256'])
                or type(row['bytes']) is not int or not 0<row['bytes']<=262144 or type(row['mount_readonly']) is not bool):
            raise ValueError('SGLANG_NATIVE_LIVE_ASSET_ROW_INVALID')
        match=match and row['sha256']==wanted['sha256'] and row['bytes']==wanted['bytes'] and row['mount_readonly'] is True
    return {'asset_bytes_and_readonly_mount_match':bool(match),'asset_count':len(expected),
        'inventory_sha256':sha256_hex(canonical_json(packet)),'mountinfo_sha256':packet['mountinfo_sha256']}


def _audits(source,assets,phase,settings,sources):
    gaps=[];source_result=asset_result=None
    try:
        source_result=sources['analyze'](source)
        if source_result['source_groups']['native_session_sources']['source_bytes_match'] is not True:
            gaps.append(phase+'_source_bytes_mismatch')
    except (KeyError,TypeError,ValueError):gaps.append(phase+'_source_inventory_unverified')
    try:
        asset_result=_assets(assets,settings['expected_assets'])
        if asset_result['asset_bytes_and_readonly_mount_match'] is not True:gaps.append(phase+'_assets_or_mount_mismatch')
    except (KeyError,TypeError,ValueError):gaps.append(phase+'_asset_inventory_unverified')
    return source_result,asset_result,gaps


def _preflight(source_before,assets_before,binding_before_sha256,*,settings,sources):
    source,assets,gaps=_audits(source_before,assets_before,'before',settings,sources)
    if binding_before_sha256!=settings['binding_sha256']:gaps.append('before_target_binding_mismatch')
    return {'schema':'guard-sglang-native-live-preflight/1','may_read_recordings':not gaps,
        'source_assessment':source,'asset_assessment':assets,'gaps':sorted(gaps),
        'producer_authenticated':False,'whole_scope_complete':False}


def _project(envelope,*,settings,sources,frame):
    fields={'schema','environment_ref','target_sha256','receipt_sha256','binding_before_sha256','binding_after_sha256',
        'reader_source_sha256','source_inventory_reader_sha256','asset_inventory_reader_sha256',
        'source_before','source_after','assets_before','assets_after','packet','transport_report'}
    if (type(envelope) is not dict or set(envelope)!=fields or envelope['schema']!='guard-sglang-live-native-envelope/1'
            or envelope['environment_ref']!=settings['environment_ref'] or envelope['target_sha256']!=settings['target_sha256']
            or envelope['receipt_sha256']!=settings['receipt_sha256']
            or any(envelope[k]!=settings[k] for k in ('source_inventory_reader_sha256','asset_inventory_reader_sha256'))
            or envelope['reader_source_sha256']!=frame['reader_source_sha256']):
        raise ValueError('SGLANG_NATIVE_LIVE_ENVELOPE_SCOPE_INVALID')
    source_results=[];asset_results=[];gaps=[]
    for phase in ('before','after'):
        source,assets,missing=_audits(envelope['source_'+phase],envelope['assets_'+phase],phase,settings,sources)
        source_results.append(source);asset_results.append(assets);gaps.extend(missing)
        if envelope['binding_'+phase+'_sha256']!=settings['binding_sha256']:gaps.append(phase+'_target_binding_mismatch')
    if all(asset_results) and asset_results[0]['mountinfo_sha256']!=asset_results[1]['mountinfo_sha256']:
        gaps.append('asset_mount_namespace_changed')
    report=envelope['transport_report']
    if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
            or type(report['capture_complete']) is not bool or type(report['collection_gap']) is not bool
            or type(report['cleanup_errors']) is not list or len(report['cleanup_errors'])>32
            or any(type(v) is not str or not 0<len(v)<=256 for v in report['cleanup_errors'])):
        raise ValueError('SGLANG_NATIVE_LIVE_TRANSPORT_REPORT_INVALID')
    if report['capture_complete'] is not True or report['collection_gap']:gaps.append('native_transport_capture_incomplete')
    if report['cleanup_errors']:gaps.append('native_transport_cleanup_unverified')
    projection=None
    try:
        projection=frame['project'](envelope['packet'])
        if projection['all_current_process_contexts_verified'] is not True:gaps.append('native_current_process_context_unverified')
    except (KeyError,TypeError,ValueError):gaps.append('native_recording_packet_unverified')
    if projection is not None:
        # A source/asset/target failure preserves only an explicitly unqualified
        # candidate projection. It cannot become an eligible live cost input.
        projection['current_target_and_assets_verified']=not gaps
    try:packet_sha=sha256_hex(canonical_json(envelope['packet']))
    except (TypeError,ValueError):packet_sha=None;gaps.append('native_packet_digest_unavailable')
    return {'schema':'guard-sglang-bound-native-candidate-capture/1','environment_ref':settings['environment_ref'],
        'target_sha256':settings['target_sha256'],'binding_sha256':settings['binding_sha256'],
        'receipt_sha256':settings['receipt_sha256'],'reader_source_sha256':frame['reader_source_sha256'],
        'source_assessments':source_results,'asset_assessments':asset_results,
        'packet_sha256':packet_sha,'projection':projection,
        'collection_usable':not gaps,'collection_gaps':sorted(set(gaps)),
        'observation_gaps':projection['gaps'] if projection is not None else [],
        'data_origin':settings['data_origin'],'producer_authenticated':False,'runtime_qualified':False,
        'gpu_execution':False,'whole_scope_complete':False}
