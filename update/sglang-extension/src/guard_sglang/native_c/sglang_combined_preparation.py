"""Assemble one boot with independent keys/sinks; no native qualification."""
from pathlib import Path
import os
import re

from guard.models import canonical_json, sha256_hex
from . import sglang_profiler_preparation as profiler
from . import sglang_request_identity_preparation as identity
from . import sglang_log_integrity_preparation as log_integrity
from . import sglang_initialization_preparation as initialization
from . import sglang_usage_network_preparation as usage_network
from . import sglang_model_selection_preparation as model_selection
from . import sglang_input_path_preparation as input_path
from . import sglang_graph_preparation as graph
from . import sglang_response_preparation as responses
from . import sglang_audit_auth_preparation as audit_auth
from . import sglang_supply_preparation as supply
from .sglang_input_path_sensor import SLOTS as INPUT_SLOTS
from .sglang_usage_network_sensor import SLOTS as USAGE_SLOTS
from .sglang_request_identity_sensor import session_paths

SLOTS = ('lif10', 'lif12', 'req12')


def _merge(target, incoming):
    for name, raw in incoming.items():
        if name in target and target[name] != raw:
            raise ValueError('SGLANG_COMBINED_ASSET_CONFLICT')
        target[name] = raw


def _assemble(version, profiler_receipt, identity_receipts, log_receipt=None, init_receipt=None, usage_receipts=None, model_receipt=None, input_receipts=None, graph_receipt=None, response_receipt=None, audit_receipts=None, supply_receipts=None, *, include_reader_native_monitor=False, include_reader_task_result_monitor=False):
    assets = profiler.validate_session(profiler_receipt)
    if profiler_receipt['version'] != version or set(identity_receipts) != set(SLOTS):
        raise ValueError('SGLANG_COMBINED_SESSION_UNVERIFIED')
    slots = {}
    for slot in SLOTS:
        receipt = identity_receipts[slot]
        extra = identity.validate_session(receipt)
        if receipt['version'] != version or receipt['slot'] != slot:
            raise ValueError('SGLANG_COMBINED_SESSION_UNVERIFIED')
        _merge(assets, extra)
        settings, key = session_paths(slot)
        slots[slot] = {'settings_path': settings, 'key_sha256': receipt['private_files'][key]['sha256']}
        if receipt.get('native_flow_enabled') is True:
            slots[slot]['native_flow_enabled'] = True
        if receipt.get('native_scheduler_flow_enabled') is True:
            slots[slot]['native_scheduler_flow_enabled'] = True
    if len({receipt.get('native_flow_enabled', False) for receipt in identity_receipts.values()}) != 1:
        raise ValueError('SGLANG_COMBINED_REQUEST_FLOW_SELECTION_MIXED')
    if len({receipt.get('native_scheduler_flow_enabled', False) for receipt in identity_receipts.values()}) != 1:
        raise ValueError('SGLANG_COMBINED_SCHEDULER_FLOW_SELECTION_MIXED')
    sessions = [profiler_receipt['session'], *(r['session'] for r in identity_receipts.values())]
    key_digests = [r['private_files'][session_paths(slot)[1]]['sha256'] for slot, r in identity_receipts.items()]
    logging = None
    if log_receipt is not None:
        extra = log_integrity.validate_session(log_receipt)
        if log_receipt['version'] != version:
            raise ValueError('SGLANG_COMBINED_SESSION_UNVERIFIED')
        _merge(assets, extra)
        sessions.append(log_receipt['session'])
        key_digests.append(log_receipt['private_files']['log-integrity-key.json']['sha256'])
        logging = {'key_sha256': key_digests[-1]}
    if init_receipt is not None:
        extra = initialization.validate_session(init_receipt)
        if init_receipt['version'] != version: raise ValueError('SGLANG_COMBINED_SESSION_UNVERIFIED')
        _merge(assets, extra)
        admission = init_receipt['admission']
        settings, filename = session_paths('lif07')
        slots['lif07'] = {'settings_path': settings, 'key_sha256': admission['private_files'][filename]['sha256']}
        key_digests.append(slots['lif07']['key_sha256'])
        sessions.extend((init_receipt['session'], admission['session']))
        if 'delay' in init_receipt:
            sessions.append(init_receipt['delay']['session'])
    usage = None
    if usage_receipts is not None:
        if type(usage_receipts) is not dict or set(usage_receipts) != set(USAGE_SLOTS):
            raise ValueError('SGLANG_COMBINED_USAGE_SESSION_UNVERIFIED')
        usage = {}
        for slot in USAGE_SLOTS:
            receipt = usage_receipts[slot]
            extra = usage_network.validate_session(receipt)
            if receipt['slot'] != slot or receipt['version'] != version:
                raise ValueError('SGLANG_COMBINED_USAGE_SESSION_UNVERIFIED')
            _merge(assets, extra)
            metadata, = receipt['private_files'].values()
            usage[slot] = {'key_sha256': metadata['sha256']}
            key_digests.append(metadata['sha256'])
            sessions.append(receipt['session'])
    model = None
    if model_receipt is not None:
        _merge(assets, model_selection.validate_session(model_receipt))
        if model_receipt['version'] != version: raise ValueError('SGLANG_COMBINED_MODEL_SESSION_INVALID')
        sessions.append(model_receipt['session'])
        metadata, = model_receipt['private_files'].values()
        key_digests.append(metadata['sha256'])
        model = {'key_sha256': metadata['sha256']}
    inputs = None
    if input_receipts is not None:
        if type(input_receipts) is not dict or set(input_receipts) != set(INPUT_SLOTS):
            raise ValueError('SGLANG_COMBINED_INPUT_SESSIONS_INVALID')
        inputs = {}
        for slot in INPUT_SLOTS:
            receipt = input_receipts[slot]
            _merge(assets, input_path.validate_session(receipt))
            if receipt['slot'] != slot or receipt['version'] != version: raise ValueError('SGLANG_COMBINED_INPUT_SESSION_INVALID')
            metadata, = receipt['private_files'].values()
            sessions.append(receipt['session']);key_digests.append(metadata['sha256'])
            inputs[slot] = {'key_sha256': metadata['sha256']}
    if graph_receipt is not None:
        _merge(assets,graph.validate_session(graph_receipt))
        if graph_receipt['version']!=version:raise ValueError('SGLANG_COMBINED_GRAPH_SESSION_INVALID')
        sessions.append(graph_receipt['session'])
    response_metadata=None
    if response_receipt is not None:
        _merge(assets,responses.validate_session(response_receipt))
        if response_receipt['version']!=version:raise ValueError('SGLANG_COMBINED_RESPONSE_SESSION_INVALID')
        sessions.append(response_receipt['session'])
        metadata,=response_receipt['private_files'].values()
        key_digests.append(metadata['sha256']);response_metadata={'key_sha256':metadata['sha256']}
    audit_metadata=None
    if audit_receipts is not None:
        if type(audit_receipts) is not dict or set(audit_receipts)!=set(audit_auth.sensor.SLOTS):raise ValueError('SGLANG_COMBINED_AUDIT_SLOTS_INVALID')
        audit_metadata={}
        for slot,receipt in audit_receipts.items():
            _merge(assets,audit_auth.validate_session(receipt))
            if receipt['version']!=version or receipt['slot']!=slot:raise ValueError('SGLANG_COMBINED_AUDIT_SLOT_UNVERIFIED')
            sessions.append(receipt['session']);metadata,=receipt['private_files'].values();key_digests.append(metadata['sha256'])
            audit_metadata[slot]={'key_sha256':metadata['sha256'],'model_sensor_sha256':receipt['assets']['guard_model_selection_sensor.py']['sha256']}
    if type(include_reader_task_result_monitor) is not bool or (
            include_reader_task_result_monitor and include_reader_native_monitor is not True):
        raise ValueError('SGLANG_COMBINED_SUP12_TASK_MONITOR_SCOPE_INVALID')
    if type(include_reader_native_monitor) is not bool or (
            include_reader_native_monitor and (supply_receipts is None or 'sup12' not in supply_receipts)):
        raise ValueError('SGLANG_COMBINED_SUP12_MONITOR_SCOPE_INVALID')
    supply_metadata = None
    if supply_receipts is not None:
        allowed_slots = ({"sup07", "sup12"}, set(supply.sensor.SLOTS))
        if type(supply_receipts) is not dict or set(supply_receipts) not in allowed_slots:
            raise ValueError('SGLANG_COMBINED_SUPPLY_SLOTS_INVALID')
        supply_metadata = {}
        for slot, receipt in supply_receipts.items():
            _merge(assets, supply.validate_session(receipt))
            if receipt['version'] != version or receipt['slot'] != slot:
                raise ValueError('SGLANG_COMBINED_SUPPLY_SLOT_UNVERIFIED')
            sessions.append(receipt['session']); metadata, = receipt['private_files'].values()
            key_digests.append(metadata['sha256'])
            supply_metadata[slot] = {'key_sha256': metadata['sha256'],
                'base_sha256': receipt['assets']['guard_lifecycle_base.py']['sha256'],
                'helper_sha256': receipt['assets']['guard_request_identity_sensor.py']['sha256'],
                'sealed_sha256': receipt['assets']['guard_sealed_session.py']['sha256']}
    if len(set(sessions)) != len(sessions) or len(set(key_digests)) != len(key_digests):
        raise ValueError('SGLANG_COMBINED_SESSION_REUSED')
    template = (Path(__file__).with_name('assets') / 'sglang_combined_bootstrap_v1.py.txt').read_text(encoding='utf-8')
    monitor_options = {}
    if include_reader_native_monitor:
        monitor_options['reader_native_monitor'] = True
    if include_reader_task_result_monitor:
        monitor_options['reader_task_result_monitor'] = True
    bootstrap = template.replace('__GUARD_VERSION__', repr(version)).replace(
        '__GUARD_ASSETS__', repr({name: sha256_hex(raw) for name, raw in assets.items()
                                 if name not in {'sitecustomize.py', 'launch.py'}})).replace(
        '__GUARD_SLOTS__', repr(slots)).replace('__GUARD_LOGGING__', repr(logging)).replace(
        '__GUARD_USAGE_NETWORK__', repr(usage)).replace('__GUARD_MODEL_SELECTION__', repr(model)).replace(
        '__GUARD_INPUT_PATH__', repr(inputs)).replace(
        '__GUARD_GRAPH__', repr(graph_receipt is not None)).replace(
        '__GUARD_RESPONSES__',repr(response_metadata)).replace(
        '__GUARD_AUDIT_AUTH__',repr(audit_metadata)).replace('__GUARD_SUPPLY__', repr(supply_metadata)).replace(
        '__GUARD_SUP12_NATIVE_MONITOR__',
        f", **({monitor_options!r} if slot == 'sup12' else {{}})" if monitor_options else '').replace(
        '__GUARD_INITIALIZATION__', repr(init_receipt is not None)).replace(
        '__GUARD_DELAY__', repr({'plan_sha256': sha256_hex(assets['initialization-delay-plan.json'])}
            if init_receipt is not None and 'delay' in init_receipt else None)).replace(
        '__GUARD_PROFILER_SHA__', repr(sha256_hex(assets['bootstrap.py']))).encode()
    assets['combined-bootstrap.py'] = bootstrap
    entries = profiler.entry_assets(bootstrap, filename='combined-bootstrap.py', namespace='_guard_sglang_combined_bootstrap')
    assets['combined-launch.py'] = entries['launch.py']
    assets['sitecustomize.py'] = entries['sitecustomize.py']
    return assets


def _receipt(version, assets, profiler_receipt, identities, log_receipt=None, init_receipt=None, usage_receipts=None, model_receipt=None, input_receipts=None, graph_receipt=None, response_receipt=None, audit_receipts=None, supply_receipts=None, *, include_reader_native_monitor=False, include_reader_task_result_monitor=False):
    receipt = {'schema': 'guard-sglang-combined-candidate-session/1', 'version': version,
        'assets': {name: {'bytes': len(raw), 'sha256': sha256_hex(raw)} for name, raw in assets.items()},
        'profiler': profiler_receipt, 'request_identity': identities,
        'private_files': {name: row for receipt in identities.values() for name, row in receipt['private_files'].items()},
        'launch_command': ['python3', '/guard-lifecycle/combined-launch.py'],
        'required_environment': {'PYTHONPATH': '/guard-lifecycle'},
        'private_file_mode': '0600', 'data_directory_mode': '0700',
        'request_id_prefixes': {slot: 'byul-' + slot + '-' for slot in SLOTS},
        'same_process_and_child_launch_integrated': True, 'separate_request_sessions': True,
        'native_producer_registered': False, 'runtime_qualified': False, 'gpu_execution': False,
        'whole_check_complete': False,
        'required_before_execution': ['combined readonly asset/key and owned sink mounts',
            'combined owned source/asset collection and per-check policy bindings',
            'actual Linux/image/spawn and GPU qualification', 'request termination/retry/output evidence']}
    if log_receipt is not None:
        receipt['schema'] = 'guard-sglang-combined-candidate-session/2'
        receipt['log_integrity'] = log_receipt
        receipt['private_files'].update(log_receipt['private_files'])
        receipt['required_before_execution'].append('raw stdout log boundaries and display evidence')
    if init_receipt is not None:
        receipt['schema'] = 'guard-sglang-combined-candidate-session/3'
        receipt['initialization'] = init_receipt
        receipt['private_files'].update(init_receipt['private_files'])
        receipt['request_id_prefixes']['lif07'] = 'byul-lif07-'
        receipt['required_before_execution'].append('startup delay controller and preparation/admission boundary evidence')
        if 'delay' in init_receipt:
            receipt['schema'] = 'guard-sglang-combined-candidate-session/4'
            receipt['initialization_delay_integrated'] = True
    if usage_receipts is not None:
        receipt['schema'] = 'guard-sglang-combined-candidate-session/5'
        receipt['usage_network'] = usage_receipts
        for selected in usage_receipts.values(): receipt['private_files'].update(selected['private_files'])
        receipt['usage_network_integrated'] = True
        receipt['required_before_execution'].append('native report purpose/fields, socket outcomes and independent sink receipts')
    if model_receipt is not None:
        receipt['schema'] = 'guard-sglang-combined-candidate-session/6'
        receipt['model_selection'] = model_receipt
        receipt['private_files'].update(model_receipt['private_files'])
        receipt['model_selection_integrated'] = True
        receipt['required_before_execution'].append('credential-bound model selector/worker lineage and retirement evidence')
    if input_receipts is not None:
        receipt['schema'] = 'guard-sglang-combined-candidate-session/7'
        receipt['input_path'] = input_receipts
        for selected in input_receipts.values(): receipt['private_files'].update(selected['private_files'])
        receipt['input_path_integrated'] = True
        receipt['required_before_execution'].append('per-check input policy/trials and actual token/code/worker consumption evidence')
    if all(r.get('native_flow_enabled') is True for r in identities.values()):
        receipt['schema'] = 'guard-sglang-combined-candidate-session/8'
        receipt['native_request_flow_integrated'] = True
    if all(r.get('native_scheduler_flow_enabled') is True for r in identities.values()):
        receipt['schema'] = 'guard-sglang-combined-candidate-session/9'
        receipt['native_scheduler_flow_integrated'] = True
    if graph_receipt is not None:
        receipt['schema']='guard-sglang-combined-candidate-session/10'
        receipt['cuda_graph']=graph_receipt
        receipt['cuda_graph_integrated']=True
        receipt['required_before_execution'].append('full CUDA graph input refresh/output consumption/buffer lifetime and GPU qualification')
    if response_receipt is not None:
        receipt['schema']='guard-sglang-combined-candidate-session/11'
        receipt['stored_responses']=response_receipt
        receipt['stored_responses_integrated']=True
        receipt['private_files'].update(response_receipt['private_files'])
        receipt['required_before_execution'].append('response store/task and actual principal/worker/GPU effect correspondence')
    if audit_receipts is not None:
        receipt['schema']='guard-sglang-combined-candidate-session/12'
        receipt['audit_auth']=audit_receipts;receipt['audit_auth_integrated']=True
        for selected in audit_receipts.values():receipt['private_files'].update(selected['private_files'])
        receipt['required_before_execution'].append('per-check auth decision and actual audit record/copy treatment evidence')

    if supply_receipts is not None:
        receipt['schema'] = 'guard-sglang-combined-candidate-session/13'
        receipt['supply'] = supply_receipts; receipt['supply_integrated'] = True
        for selected in supply_receipts.values(): receipt['private_files'].update(selected['private_files'])
        receipt['required_before_execution'].append('cache writer/integrity and native reader/dependency/effect qualification')
    if include_reader_native_monitor:
        receipt['sup12_native_monitor_requested'] = True
    if include_reader_task_result_monitor:
        receipt['sup12_task_result_monitor_requested'] = True
    if profiler_receipt.get('session_identity_requested') is True:
        receipt['profiler_session_identity_integrated'] = True
    return receipt


def candidate_session(version, *, include_log_integrity=False, include_initialization=False, initialization_delay=None, include_usage_network=False, include_model_selection=False, include_input_path=False, include_request_flow=False, include_scheduler_flow=False, include_cuda_graph=False, include_stored_responses=False, include_audit_auth=False, include_supply=False, include_supply_consumption=True, include_profiler_session_identity=False, include_reader_native_monitor=False, include_reader_task_result_monitor=False):
    if any(type(v) is not bool for v in (include_log_integrity, include_initialization, include_usage_network, include_model_selection, include_input_path, include_request_flow, include_scheduler_flow, include_cuda_graph, include_stored_responses, include_audit_auth, include_supply, include_supply_consumption, include_profiler_session_identity)):
        raise ValueError('SGLANG_COMBINED_LOG_SELECTION_INVALID')
    if type(include_reader_task_result_monitor) is not bool or (
            include_reader_task_result_monitor and include_reader_native_monitor is not True):
        raise ValueError('SGLANG_COMBINED_SUP12_TASK_MONITOR_SCOPE_INVALID')
    if type(include_reader_native_monitor) is not bool or (include_reader_native_monitor and not include_supply):
        raise ValueError('SGLANG_COMBINED_SUP12_MONITOR_SCOPE_INVALID')
    if include_scheduler_flow and not include_request_flow:
        raise ValueError('SGLANG_COMBINED_SCHEDULER_REQUIRES_REQUEST_FLOW')
    if initialization_delay is not None and not include_initialization:
        raise ValueError('SGLANG_COMBINED_INITIALIZATION_DELAY_SCOPE_INVALID')
    _, profiled = profiler.candidate_session(version,
        session_identity=include_profiler_session_identity)
    private, identities = {}, {}
    for slot in SLOTS:
        _, files, identities[slot] = identity.candidate_session(version, slot=slot, include_flow=include_request_flow, include_scheduler=include_scheduler_flow)
        _merge(private, files)
    logged = None
    if include_log_integrity:
        _, files, logged = log_integrity.candidate_session(version)
        _merge(private, files)
    initialized = None
    if include_initialization:
        _, files, initialized = initialization.candidate_session(version, delay=initialization_delay)
        _merge(private, files)
    usage = None
    if include_usage_network:
        usage = {}
        for slot in USAGE_SLOTS:
            _, files, usage[slot] = usage_network.candidate_session(version, slot=slot)
            _merge(private, files)
    model = None
    if include_model_selection:
        _, files, model = model_selection.candidate_session(version)
        _merge(private, files)
    inputs = None
    if include_input_path:
        inputs = {}
        for slot in INPUT_SLOTS:
            _, files, inputs[slot] = input_path.candidate_session(version, slot=slot)
            _merge(private, files)
    graphed=graph.candidate_session(version)[1] if include_cuda_graph else None
    responded=None
    if include_stored_responses:
        _,files,responded=responses.candidate_session(version);_merge(private,files)
    audited=None
    if include_audit_auth:
        audited={}
        for slot in audit_auth.sensor.SLOTS:
            _,files,audited[slot]=audit_auth.candidate_session(version,slot);_merge(private,files)
    supplied = None
    if include_supply:
        supplied = {}
        slots = supply.sensor.SLOTS if include_supply_consumption else ("sup07", "sup12")
        for slot in slots:
            _, files, supplied[slot] = supply.candidate_session(version, slot); _merge(private, files)
    assets = _assemble(version, profiled, identities, logged, initialized, usage, model, inputs, graphed, responded, audited, supplied,
        include_reader_native_monitor=include_reader_native_monitor,
        include_reader_task_result_monitor=include_reader_task_result_monitor)
    return assets, private, _receipt(version, assets, profiled, identities, logged, initialized, usage, model, inputs, graphed, responded, audited, supplied,
        include_reader_native_monitor=include_reader_native_monitor,
        include_reader_task_result_monitor=include_reader_task_result_monitor)


def validate_session(receipt):
    try:
        if type(receipt) is not dict:
            raise ValueError
        logged = receipt.get('log_integrity')
        initialized = receipt.get('initialization')
        usage = receipt.get('usage_network')
        model = receipt.get('model_selection')
        inputs = receipt.get('input_path')
        graphed=receipt.get('cuda_graph')
        responded=receipt.get('stored_responses')
        audited=receipt.get('audit_auth')
        supplied = receipt.get('supply')
        include_reader_native_monitor = receipt.get('sup12_native_monitor_requested', False)
        include_reader_task_result_monitor = receipt.get('sup12_task_result_monitor_requested', False)
        assets = _assemble(receipt['version'], receipt['profiler'], receipt['request_identity'], logged, initialized, usage, model, inputs, graphed, responded, audited, supplied,
            include_reader_native_monitor=include_reader_native_monitor,
            include_reader_task_result_monitor=include_reader_task_result_monitor)
        expected = _receipt(receipt['version'], assets, receipt['profiler'], receipt['request_identity'], logged, initialized, usage, model, inputs, graphed, responded, audited, supplied,
            include_reader_native_monitor=include_reader_native_monitor,
            include_reader_task_result_monitor=include_reader_task_result_monitor)
        if receipt != expected:
            raise ValueError
        return assets
    except (KeyError, TypeError, ValueError):
        raise ValueError('SGLANG_COMBINED_SESSION_UNVERIFIED') from None


def asset_inventory_profile(receipt):
    assets = validate_session(receipt)
    expected = {**receipt['assets'], **receipt['private_files']}
    schema = 'guard-sglang-combined-asset-inventory/1'
    reader = (Path(__file__).with_name('assets') / 'sglang_profiler_asset_inventory_v1.py.txt').read_text(encoding='utf-8')
    reader = reader.replace('__GUARD_FILES__', repr(tuple(sorted(expected)))).replace(
        '__GUARD_PRIVATE_FILES__', repr(tuple(sorted(receipt['private_files'])))).replace('__GUARD_INVENTORY_SCHEMA__', repr(schema))

    def assess(packet):
        if (type(packet) is not dict or set(packet) != {'schema', 'assets', 'mountinfo_sha256', 'producer_authenticated'}
                or packet['schema'] != schema or packet['producer_authenticated'] is not False
                or type(packet['mountinfo_sha256']) is not str or re.fullmatch('[0-9a-f]{64}', packet['mountinfo_sha256']) is None
                or type(packet['assets']) is not dict or packet['assets'].keys() != expected.keys()
                or any(packet['assets'][name] != {**metadata, 'mount_readonly': True} for name, metadata in expected.items())):
            raise ValueError('SGLANG_COMBINED_BOOTSTRAP_ASSETS_UNVERIFIED')
        return {'asset_count': len(assets), 'private_file_count': len(receipt['private_files']),
                'asset_bytes_match': True, 'private_key_metadata_match': True, 'mount_readonly': True,
                'runtime_qualified': False, 'native_producer_registered': False}

    return {'reader': {'inventory_script': reader, 'inventory_script_sha256': sha256_hex(reader.encode())}, 'assess': assess}


def write_session(path, version, *, include_log_integrity=False, include_initialization=False, initialization_delay=None, include_usage_network=False, include_model_selection=False, include_input_path=False, include_request_flow=False, include_scheduler_flow=False, include_cuda_graph=False, include_stored_responses=False, include_audit_auth=False, include_supply=False, include_supply_consumption=True, include_profiler_session_identity=False, include_reader_native_monitor=False, include_reader_task_result_monitor=False):
    """New owned Linux directory only; no existing file replacement or key echo."""
    if os.name != 'posix' or not hasattr(os, 'geteuid'):
        raise ValueError('SGLANG_COMBINED_PRIVATE_LINUX_OUTPUT_REQUIRED')
    path = Path(path).absolute()
    if path.name in {'', '.', '..'}:
        raise ValueError('SGLANG_COMBINED_OUTPUT_INVALID')
    assets, private, receipt = candidate_session(version, include_log_integrity=include_log_integrity,
        include_initialization=include_initialization, initialization_delay=initialization_delay,
        include_usage_network=include_usage_network, include_model_selection=include_model_selection, include_input_path=include_input_path, include_request_flow=include_request_flow, include_scheduler_flow=include_scheduler_flow, include_cuda_graph=include_cuda_graph, include_stored_responses=include_stored_responses, include_audit_auth=include_audit_auth, include_supply=include_supply,
        include_supply_consumption=include_supply_consumption,
        include_profiler_session_identity=include_profiler_session_identity,
        include_reader_native_monitor=include_reader_native_monitor,
        include_reader_task_result_monitor=include_reader_task_result_monitor)
    directory = parent = None
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    try:
        parent = os.open(path.anchor, flags)
        for part in path.parent.parts[1:]:
            child = os.open(part, flags, dir_fd=parent)
            os.close(parent)
            parent = child
        os.mkdir(path.name, mode=0o700, dir_fd=parent)
        directory = os.open(path.name, flags, dir_fd=parent)
        owner = os.fstat(directory)
        if owner.st_uid != os.geteuid() or owner.st_mode & 0o777 != 0o700:
            raise ValueError('SGLANG_COMBINED_OUTPUT_OWNER_UNVERIFIED')
        files = {**assets, **private, 'candidate-session.json': canonical_json(receipt)}
        for name, raw in files.items():
            fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
            try:
                os.fchmod(fd, 0o600)
                view = memoryview(raw)
                while view:
                    wrote = os.write(fd, view)
                    if wrote <= 0:
                        raise OSError('SGLANG_COMBINED_OUTPUT_WRITE_UNAVAILABLE')
                    view = view[wrote:]
            finally:
                os.close(fd)
        current = os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        reopened = os.open(path, flags)
        try:
            identity = lambda value: (value.st_dev, value.st_ino, value.st_uid, value.st_mode)
            if len({identity(value) for value in (owner, os.fstat(directory), current, os.fstat(reopened))}) != 1:
                raise ValueError('SGLANG_COMBINED_OUTPUT_CHANGED')
        finally:
            os.close(reopened)
        return receipt
    finally:
        if directory is not None:
            os.close(directory)
        if parent is not None:
            os.close(parent)
