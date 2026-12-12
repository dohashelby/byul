"""Exact-source process-tree recipe and raw-envelope consumer, OBS-02.

This supplies point-in-time process state, not a worker role, shutdown
authorization, interval-wide absence, OS exit or host/device cleanup proof.
"""
import base64
from copy import deepcopy
from functools import partial
from importlib.resources import files
import zlib
from guard.models import canonical_json,sha256_hex
from . import process_observation as process,process_analysis,process_tree_observation as observer

SOURCE_SHA256='d003ebf481177f7453ca8b0e46bfe5491a888692560884730f36cd750c163c48'
FIELDS=('context','source_process_context','namespace_pid_chain','executable_link_sha256',
    'executable_device','executable_inode','network_namespace')
GAPS={'linux_process_tree_support_unavailable','selected_parent_generation_unverified',
    'process_tree_inspection_unavailable','process_namespace_scan_bound_reached',
    'process_namespace_scan_time_bound_reached','process_namespace_entry_unreadable_or_changed',
    'process_descendant_detail_bound_reached','selected_descendant_identity_or_parent_changed'}


def _source():
    raw=files(__package__).joinpath('process_tree_observation.py').read_bytes()
    if sha256_hex(raw)!=SOURCE_SHA256:raise ValueError('SGLANG_PROCESS_TREE_SOURCE_CHANGED')
    return raw


def prepare_process_tree_input(parent,*,version,environment_sha256,target_sha256,binding_sha256,attempt_sha256,timeout_ms=1000):
    if not process_analysis._metadata(parent):raise ValueError('SGLANG_PROCESS_TREE_PARENT_UNVERIFIED')
    watch=process.prepare_watch_input(parent,version=version,environment_sha256=environment_sha256,
        target_sha256=target_sha256,binding_sha256=binding_sha256,attempt_sha256=attempt_sha256,timeout_ms=timeout_ms)
    raw=files(__package__).joinpath('process_observation.py').read_bytes()
    if sha256_hex(raw)!=observer.PROCESS_SHA256:raise ValueError('SGLANG_PROCESS_TREE_DEPENDENCY_UNVERIFIED')
    config={'schema':'guard-sglang-process-tree-input/1','watch':watch,'process_source_zlib_base64':base64.b64encode(zlib.compress(raw,9)).decode()}
    observer.validate_input(config,process);return config


def process_tree_recipe(config):
    observer.dependency(config);observer.validate_input(config,process);raw=_source()
    if len(canonical_json(config))>16384:raise ValueError('SGLANG_PROCESS_TREE_INPUT_BOUND')
    return {'schema':'guard-sglang-process-tree-recipe/1','source':raw,'source_sha256':SOURCE_SHA256,
        'stdin':canonical_json(config),'stdin_sha256':sha256_hex(canonical_json(config)),
        'project':partial(project_process_tree,config=deepcopy(config)),
        'requires':['Independent observer in selected procfs PID view with the same effective UID; no privilege change',
            'Exact selected parent PID/start/executable and same clock, unchanged before/after target and observer',
            'Bounded passive snapshot only; no worker absence during an interval or cleanup inferred'],
        'producer_authenticated':False,'whole_scope_complete':False}


def _same_identity(left,right):
    return all(left[key]==right[key] for key in FIELDS)


def _clock(left,right):
    return all(left['context'][key]==right['context'][key] for key in ('boot_sha256','time_namespace','time_offsets_sha256'))


def project_process_tree(envelope,*,config):
    observer.dependency(config);observer.validate_input(config,process);_source();watch=config['watch']
    keys={'source_before_sha256','source_after_sha256','stdin_sha256','binding_before_sha256','binding_after_sha256',
        'observer_before','observer_after','same_observer_executable_before_after','packet','transport_report','data_origin'}
    if (type(envelope) is not dict or set(envelope)!=keys
            or any(envelope[k]!=SOURCE_SHA256 for k in ('source_before_sha256','source_after_sha256'))
            or envelope['stdin_sha256']!=sha256_hex(canonical_json(config)) or type(envelope['data_origin']) is not str
            or envelope['data_origin'] not in ('EXAMPLE','FIELD_CANDIDATE')):
        raise ValueError('SGLANG_PROCESS_TREE_ENVELOPE_UNVERIFIED')
    packet=envelope['packet'];pk={'schema',*observer.SCOPE,'started_ns','finished_ns','observer_before','observer_after',
        'parent_before','parent_after','descendants','visited_pid_entries','other_uid_entries_skipped','gaps',
        'lifetime_worker_absence_verified','cleanup_or_device_release_verified','producer_authenticated','whole_scope_complete'}
    if (type(packet) is not dict or set(packet)!=pk or packet['schema']!='guard-sglang-process-tree-snapshot/1'
            or any(packet[k]!=watch[k] for k in observer.SCOPE)
            or not process._integer(packet['started_ns']) or not process._integer(packet['finished_ns'])
            or packet['finished_ns']<packet['started_ns'] or type(packet['descendants']) is not list
            or len(packet['descendants'])>observer.MAX_DESCENDANTS
            or any(packet[k] is not False for k in ('lifetime_worker_absence_verified','cleanup_or_device_release_verified','producer_authenticated','whole_scope_complete'))
            or any(type(packet[k]) is not int or not 0<=packet[k]<=observer.MAX_PIDS for k in ('visited_pid_entries','other_uid_entries_skipped'))
            or packet['other_uid_entries_skipped']>packet['visited_pid_entries']
            or type(packet['gaps']) is not list or any(type(g) is not str or g not in GAPS for g in packet['gaps'])):
        raise ValueError('SGLANG_PROCESS_TREE_PACKET_UNVERIFIED')
    gaps=set(packet['gaps'])
    for key in ('parent_before','parent_after','observer_before','observer_after'):
        value=packet[key]
        if value is not None and (not process_analysis._metadata(value)
                or not packet['started_ns']<=value['observed_started_ns']<=value['observed_finished_ns']<=packet['finished_ns']):
            raise ValueError('SGLANG_PROCESS_TREE_METADATA_UNVERIFIED')
    parent,after,actor,last=(packet[k] for k in ('parent_before','parent_after','observer_before','observer_after'))
    anchored=bool(parent is not None and after is not None and actor is not None and last is not None
        and observer.identity_matches(parent,watch['expected']) and observer.identity_matches(after,watch['expected'])
        and _same_identity(actor,last) and _clock(parent,actor)
        and actor['context']['uid']==parent['context']['uid']
        and all(value[key] not in ('Z','X','x') for value in (parent,after,actor,last) for key in ('process_state','process_state_before'))
        and actor['observed_finished_ns']<=parent['observed_started_ns']
        and parent['observed_finished_ns']<=after['observed_started_ns']
        and after['observed_finished_ns']<=last['observed_started_ns']
        and actor['context']!=parent['context'])
    if not anchored:gaps.add('selected_parent_or_observer_anchor_unverified')
    for key in ('observer_before','observer_after'):
        if envelope[key] is not None and not process._context(envelope[key]):raise ValueError('SGLANG_PROCESS_TREE_OBSERVER_CONTEXT_UNVERIFIED')
    observer_bound=bool(actor is not None and last is not None and actor['context']==envelope['observer_before']
        and last['context']==envelope['observer_after'] and envelope['same_observer_executable_before_after'] is True)
    if not observer_bound:
        gaps.add('current_observer_generation_unverified')
    target_bound=all(envelope[k]==watch['binding_sha256'] for k in ('binding_before_sha256','binding_after_sha256'))
    if not target_bound:
        gaps.add('process_tree_target_binding_unverified')
    report=envelope['transport_report']
    if (type(report) is not dict or set(report)!={'capture_complete','collection_gap','cleanup_errors'}
            or any(type(report[k]) is not bool for k in ('capture_complete','collection_gap'))
            or type(report['cleanup_errors']) is not list or len(report['cleanup_errors'])>32
            or any(type(g) is not str or not 0<len(g)<=256 for g in report['cleanup_errors'])):
        raise ValueError('SGLANG_PROCESS_TREE_TRANSPORT_INVALID')
    transport=bool(report['capture_complete'] and not report['collection_gap'] and not report['cleanup_errors'])
    if not transport:gaps.add('process_tree_transport_or_cleanup_unverified')
    rows=[];edges=[];seen=set()
    for row in packet['descendants']:
        if (type(row) is not dict or set(row)!={'parent_observer_pid','identity'}
                or not process._integer(row['parent_observer_pid'],1) or not process_analysis._metadata(row['identity'])):
            raise ValueError('SGLANG_PROCESS_TREE_DESCENDANT_UNVERIFIED')
        value=row['identity'];pid=value['context']['pid']
        if (pid in seen or pid==watch['expected']['context']['pid'] or value['context']['uid']!=watch['expected']['context']['uid']
                or not packet['started_ns']<=value['observed_started_ns']<=value['observed_finished_ns']<=packet['finished_ns']):
            raise ValueError('SGLANG_PROCESS_TREE_DESCENDANT_UNVERIFIED')
        seen.add(pid);edges.append({'pid':pid,'parent_pid':row['parent_observer_pid'],'start_ticks':value['context']['start_ticks']})
    selected=observer.descendants(edges,watch['expected']['context']['pid'],watch['expected']['context']['start_ticks'])
    for row in packet['descendants']:
        value=row['identity'];linked=value['context']['pid'] in selected
        if not linked:gaps.add('selected_descendant_parent_chain_unverified')
        eligible=bool(anchored and observer_bound and target_bound and transport and linked and _clock(value,parent)
            and parent['observed_finished_ns']<=value['observed_started_ns']<=value['observed_finished_ns']<=after['observed_started_ns'])
        if not eligible:gaps.add('selected_descendant_snapshot_unverified')
        rows.append({**deepcopy(row),'eligible_same_parent_snapshot_fact':eligible,'actual_source_worker_role_verified':False,
            'snapshot_state_is_not_readiness_or_completion':True})
    if packet['visited_pid_entries']<len(rows)+packet['other_uid_entries_skipped'] or not packet['visited_pid_entries']:
        gaps.add('process_namespace_scan_count_unverified')
    complete=bool(anchored and transport and not gaps)
    return {'schema':'guard-sglang-bound-process-tree-review/1',**{k:watch[k] for k in observer.SCOPE},
        'data_origin':envelope['data_origin'],'source_sha256':SOURCE_SHA256,'packet_sha256':sha256_hex(canonical_json(packet)),
        'source_scope':'exact_delivered_reader_bytes_and_local_recipe_resource_not_remote_install_authentication',
        'scope':'same_euid_descendants_of_selected_parent_in_observer_procfs_namespace',
        'atomic_snapshot_verified':False,'reparented_or_detached_worker_inventory_verified':False,
        'parent_before':deepcopy(parent),'parent_after':deepcopy(after),'observed_descendants':rows,
        'selected_parent_generation_observed':anchored,'bounded_scan_without_reported_gaps':complete,
        'no_descendant_seen_in_bounded_snapshot':bool(complete and not rows),'missing':sorted(gaps),
        'lifetime_worker_absence_verified':False,'actual_worker_inventory_complete':False,
        'cleanup_or_device_release_verified':False,'producer_authenticated':False,'whole_scope_complete':False}


def collect_process_tree(config,*,inspect_binding,execute_readonly,finish,limits,data_origin):
    """Reuse B's ordered bounded transport; Main supplies its selected Pod IO.

    _Run verifies the actual delivered source/stdin, raw stdout bounds, target
    before/after and transport cleanup. Local installed reader bytes are read
    before/after. This does not authenticate a remote installed distribution.
    Raw stdout is retained only when its hash equals the canonical producer
    output; arbitrary parsed/reformatted transport text is not an original.
    """
    from .collector import _Run
    if type(data_origin) is not str or data_origin not in ('EXAMPLE','FIELD_CANDIDATE'):
        raise ValueError('SGLANG_PROCESS_TREE_ORIGIN_UNVERIFIED')
    recipe=process_tree_recipe(config);run=_Run(config['watch']['binding_sha256'],inspect_binding,execute_readonly,finish,limits)
    if run.limits['reader_timeout_ms']<config['watch']['timeout_ms']:
        raise ValueError('SGLANG_PROCESS_TREE_TIMEOUT_UNVERIFIED')
    packet=None;source_before=None;source_after=None
    try:
        source_before=sha256_hex(_source());run.binding_before=run.binding('target_before')
        packet=run.read('process_tree_snapshot',recipe)
    except Exception:run.gap('process_tree','source_or_collection_unavailable')
    finally:
        try:source_after=sha256_hex(_source())
        except Exception:run.gap('process_tree','final_recipe_source_unavailable')
        report=run.complete()
    audit=run.audit(report);result={'schema':'guard-sglang-owned-process-tree-collection/1','candidate':None,
        'envelope':None,'private_packet_raw':None,'audit':audit,'whole_scope_complete':False}
    if packet is None:return result
    raw=canonical_json(packet)
    if not run.stages or run.stages[-1]['stdout_sha256']!=sha256_hex(raw):
        run.gap('process_tree','noncanonical_original');report.update(capture_complete=False,collection_gap=True)
        result['audit']=run.audit(report);return result
    before,after=(packet.get(key) for key in ('observer_before','observer_after'))
    envelope={'source_before_sha256':source_before,'source_after_sha256':source_after,
        'stdin_sha256':recipe['stdin_sha256'],'binding_before_sha256':run.binding_before,'binding_after_sha256':run.binding_after,
        'observer_before':before.get('context') if type(before) is dict else None,
        'observer_after':after.get('context') if type(after) is dict else None,
        'same_observer_executable_before_after':bool(process_analysis._metadata(before) and process_analysis._metadata(after)
            and _same_identity(before,after)),'packet':packet,'transport_report':report,'data_origin':data_origin}
    result.update(envelope=envelope,private_packet_raw=raw)
    try:result['candidate']=project_process_tree(envelope,config=config)
    except (ValueError,KeyError,TypeError):
        run.gap('process_tree','projection_unverified');report.update(capture_complete=False,collection_gap=True)
        result['audit']=run.audit(report)
    return result
