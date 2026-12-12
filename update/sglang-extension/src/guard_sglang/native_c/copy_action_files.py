"""Pinned own nonsecret action files -> existing copy-input Guard consumer.

No credential file is selected. Only the closed copy-action metadata filename
and schema are supported. A file read/clock is not issuer or treatment proof.
"""
from copy import deepcopy
import base64
import json
import os
from pathlib import Path
import re
import stat
import time

from guard.adapters.vllm_file_read_sensor import dependency
from guard.executors.base import DraftArtifact
from guard.models import Policy, Plan, canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from ..obs11_notices import _context, _read_regular, _directory
from .copy_action_originals import (collect_copy_action_inputs, review_copy_action_report,
    _scope, _review, ARTIFACT as COPY_ORIGINAL)
from .copy_inputs import review_copy_action_inputs
from .field_originals import _original, _report_graph, _reader_for_report
from .log_collection import prepare_log_outputs, publish_log_original

PROFILE = 'sglang-owned-copy-action-files/1'
ARTIFACT = 'sglang-copy-action-file-read-receipts.json'


def _reference(value):
    if (type(value) is not dict or set(value) != {'path', 'sha256'} or type(value['path']) is not str
            or not Path(value['path']).is_absolute() or type(value['sha256']) is not str
            or re.fullmatch('[0-9a-f]{64}', value['sha256']) is None):
        raise ValueError('C_COPY_ACTION_FILE_REFERENCE_REQUIRED')
    return value


def _selection(actions):
    """Metadata-only selected inputs; no path, credential or source read."""
    return [{'index': index, 'path_sha256': sha256_hex(os.fsencode(Path(ref['path']))),
        'expected_sha256': ref['sha256'],
        'operation_id': Path(ref['path']).stem.removeprefix('copy-action-')}
        for index, ref in enumerate(actions)]


def _control(ref):
    _reference(ref); path = Path(ref['path'])
    if any(p.is_symlink() for p in (path, *path.parents)): raise ValueError('C_COPY_ACTION_CONTROL_LINK')
    return strict_json(dependency(str(path), ref['sha256']), limit=262144)


def _read(ref, owner_uid):
    path = Path(ref['path']); row = {'read_state': 'SOURCE_READ_FAILED_OR_CHANGED',
        'path_sha256': sha256_hex(os.fsencode(path)), 'original_sha256': None, 'original_bytes': None,
        'file_identity': None, 'owner_uid': None, 'file_mode':None,'process': None, 'clock': None}
    raw = None; boot, process = _context(); wall, mono = time.time_ns(), time.monotonic_ns()
    try:
        if any(p.is_symlink() for p in (path, *path.parents)): raise ValueError()
        before = path.lstat(); directory = path.parent.stat()
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != owner_uid or stat.S_IMODE(before.st_mode) != 0o600
                or directory.st_uid != owner_uid or stat.S_IMODE(directory.st_mode) != 0o700): raise ValueError()
        raw, identity = _read_regular(path, 65536); after = path.lstat();after_directory=path.parent.stat()
        ident = lambda v: [v.st_dev, v.st_ino, v.st_size, v.st_mtime_ns, v.st_ctime_ns]
        if (ident(before) != identity or ident(after) != identity or after.st_uid != owner_uid
                or after.st_mode != before.st_mode or sha256_hex(raw) != ref['sha256']
                or (directory.st_dev,directory.st_ino,directory.st_uid,directory.st_mode)!=(after_directory.st_dev,after_directory.st_ino,after_directory.st_uid,after_directory.st_mode)): raise ValueError()
        row.update(read_state='READ_OK_VALID_ACTION', file_identity=identity, owner_uid=owner_uid,file_mode=stat.S_IMODE(before.st_mode))
    except FileNotFoundError: row['read_state'] = 'SOURCE_NOT_PUBLISHED'
    except (OSError, ValueError): row['read_state'] = 'SOURCE_READ_FAILED_OR_CHANGED'
    after_wall, after_mono = time.time_ns(), time.monotonic_ns(); after_boot, after_process = _context()
    if (boot != after_boot or process != after_process or after_wall < wall or after_mono < mono):
        row['read_state'] = 'READER_CLOCK_OR_PROCESS_CHANGED'
    if row['read_state']!='READER_CLOCK_OR_PROCESS_CHANGED':
        row.update(process=process, clock={'boot_sha256': boot, 'epoch_ns': [wall, after_wall], 'monotonic_ns': [mono, after_mono]})
    return (raw if row['read_state'] == 'READ_OK_VALID_ACTION' else None), row


class CopyActionFileExecutor:
    name = 'required_event_record'; version = '0.1.0+sglang-copy-action-files'
    def __init__(self, config):
        keys = {'profile', 'policy', 'selected_plan', 'prepared', 'actions', 'owner_uid', 'attempt_id', 'target_sha256'}
        if (type(config) is not dict or set(config) != keys or config['profile'] != PROFILE
                or type(config['owner_uid']) is not int or config['owner_uid'] < 0
                or type(config['actions']) is not list or len(config['actions']) > 256):
            raise ValueError('C_COPY_ACTION_FILE_SELECTION_REQUIRED')
        for key in ('policy', 'selected_plan', 'prepared'): _reference(config[key])
        paths = []
        for ref in config['actions']:
            _reference(ref); path = Path(ref['path']); paths.append(str(path))
            if re.fullmatch(r'copy-action-[0-9a-f]{32}\.json', path.name) is None:
                raise ValueError('C_COPY_ACTION_METADATA_FILE_REQUIRED')
        operations=[Path(path).stem.removeprefix('copy-action-') for path in paths]
        if len(paths) != len(set(paths)) or len(operations)!=len(set(operations)):
            raise ValueError('C_COPY_ACTION_FILE_DUPLICATED')
        self.config = deepcopy(config)

    def prepare(self, check, env, values):
        c = self.config; policy = Policy.model_validate(_control(c['policy']))
        plan = Plan.model_validate(_control(c['selected_plan'])); prepared = _control(c['prepared'])
        if values != policy.values.get('PLT-12'): raise ValueError('C_COPY_ACTION_FILE_POLICY_CHANGED')
        _review(prepared, [], env=env, policy=policy)
        _scope(check, env, policy, plan, c['attempt_id'], c['target_sha256'], prepared)
        return policy, plan, prepared

    def run(self, check, env, values, adapter, workdir):
        outputs = prepare_log_outputs(workdir, [COPY_ORIGINAL, ARTIFACT])
        policy, plan, prepared = self.prepare(check, env, values); c = self.config
        scope = _scope(check, env, policy, plan, c['attempt_id'], c['target_sha256'], prepared)
        raws = []; rows = []
        for index, ref in enumerate(c['actions']):
            raw, row = _read(ref, c['owner_uid']); row['index'] = index
            if raw is not None:
                try:
                    review_copy_action_inputs(prepared, [raw])
                    value = strict_json(raw, limit=65536)
                    if Path(ref['path']).name != 'copy-action-' + value['operation_id'] + '.json': raise ValueError()
                except (ValueError, TypeError, KeyError):
                    row['read_state'] = 'UNSUPPORTED_ACTION_SCHEMA'; raw = None
                if raw is not None:
                    row.update(original_sha256=sha256_hex(raw), original_bytes=len(raw)); raws.append(raw)
            rows.append(row)
        draft = collect_copy_action_inputs(check=check, env=env, policy=policy, plan=plan,
            attempt_id=c['attempt_id'], target_sha256=c['target_sha256'], prepared=prepared, raw_actions=raws, workdir=workdir)
        selected = _selection(c['actions'])
        packet = {'schema': 'guard-sglang-copy-action-file-reads/2', 'scope': scope,
            'selected_inputs': selected, 'selected_inputs_sha256': sha256_hex(canonical_json(selected)),
            'prepared_sha256': sha256_hex(canonical_json(prepared)), 'rows': rows,
            'actual_issuer_verified': False, 'action_writer_authenticated': False, 'independent_clock_calibrated': False,
            'actual_treatment_verified': False, 'whole_check_verified': False}
        path = outputs[ARTIFACT]; publish_log_original(path, canonical_json(packet))
        draft.artifacts.append(DraftArtifact(name=ARTIFACT, path=path, collector=PROFILE)); return draft


def copy_action_file_factory(config): return CopyActionFileExecutor(config)


def selected_copy_action_file_factory(config):
    """Existing Guard factory ABI: read only this explicit executor section."""
    if type(config) is not dict or type(config.get('required_event_record')) is not dict:
        raise ValueError('C_COPY_ACTION_FILE_EXECUTOR_SECTION_REQUIRED')
    return copy_action_file_factory(config['required_event_record'])


def review_copy_action_file_report(store, report_ref, evidence_ref):
    reviewed = review_copy_action_report(store, report_ref, evidence_ref)
    report, plan, _ = _report_graph(store, report_ref); evd = _reader_for_report(store, report, plan, evidence_ref)
    raw, artifact = _original(store, evd, ARTIFACT, 512 * 1024); packet = strict_json(raw, limit=512 * 1024)
    original, _ = _original(store, evd, COPY_ORIGINAL, 2 * 1024**2); source = strict_json(original, limit=2 * 1024**2)
    if (type(packet) is not dict or set(packet) != {'schema', 'scope', 'prepared_sha256', 'rows', 'selected_inputs', 'selected_inputs_sha256', 'actual_issuer_verified',
            'action_writer_authenticated', 'independent_clock_calibrated', 'actual_treatment_verified', 'whole_check_verified'}
            or packet['schema'] != 'guard-sglang-copy-action-file-reads/2' or packet['scope'] != source['scope']
            or packet['prepared_sha256'] != sha256_hex(canonical_json(source['prepared']))
            or type(packet['rows']) is not list or len(packet['rows']) > 256
            or any(packet[k] is not False for k in ('actual_issuer_verified', 'action_writer_authenticated',
                'independent_clock_calibrated', 'actual_treatment_verified', 'whole_check_verified'))):
        raise ValueError('C_COPY_ACTION_READ_RECEIPTS_CHANGED')
    selected = packet['selected_inputs']
    if (type(selected) is not list or len(selected) != len(packet['rows'])
            or packet['selected_inputs_sha256'] != sha256_hex(canonical_json(selected))):
        raise ValueError('C_COPY_ACTION_SELECTED_INPUTS_CHANGED')
    paths = set(); operations = set()
    for index, item in enumerate(selected):
        if (type(item) is not dict or set(item) != {'index', 'path_sha256', 'expected_sha256', 'operation_id'}
                or type(item['index']) is not int or item['index'] != index
                or any(type(item[k]) is not str or re.fullmatch('[0-9a-f]{64}',item[k]) is None
                    for k in ('path_sha256','expected_sha256'))
                or type(item['operation_id']) is not str or re.fullmatch('[0-9a-f]{32}',item['operation_id']) is None
                or item['path_sha256'] in paths or item['operation_id'] in operations):
            raise ValueError('C_COPY_ACTION_SELECTED_INPUTS_CHANGED')
        paths.add(item['path_sha256']); operations.add(item['operation_id'])
    from ..obs11_notice_contract import _clock, _process
    originals = []; read_operations = []; complete = bool(packet['rows'])
    for index, row in enumerate(packet['rows']):
        if (type(row) is not dict or set(row) != {'read_state','path_sha256','original_sha256','original_bytes',
                'file_identity','owner_uid','file_mode','process','clock','index'} or type(row['index']) is not int or row['index'] != index
                or type(row['path_sha256']) is not str or re.fullmatch('[0-9a-f]{64}',row['path_sha256']) is None
                or type(row['read_state']) is not str or row['read_state'] not in {'READ_OK_VALID_ACTION','SOURCE_NOT_PUBLISHED','SOURCE_READ_FAILED_OR_CHANGED',
                    'READER_CLOCK_OR_PROCESS_CHANGED','UNSUPPORTED_ACTION_SCHEMA'}): raise ValueError('C_COPY_ACTION_READ_ROW_CHANGED')
        if row['path_sha256'] != selected[index]['path_sha256']:
            raise ValueError('C_COPY_ACTION_SELECTED_INPUTS_CHANGED')
        if row['read_state']=='READER_CLOCK_OR_PROCESS_CHANGED':
            if row['clock'] is not None or row['process'] is not None:raise ValueError('C_COPY_ACTION_CHANGED_CLOCK_UPGRADED')
        else:_clock(row['clock']); _process(row['process'])
        if row['read_state'] == 'READ_OK_VALID_ACTION':
            if (type(row['original_sha256']) is not str or re.fullmatch('[0-9a-f]{64}',row['original_sha256']) is None
                    or type(row['original_bytes']) is not int or not 0 < row['original_bytes'] <= 65536
                    or type(row['file_identity']) is not list or len(row['file_identity']) != 5
                    or any(type(v) is not int or v < 0 for v in row['file_identity'])
                    or row['file_identity'][2] != row['original_bytes']
                    or type(row['owner_uid']) is not int or row['owner_uid'] < 0 or type(row['file_mode']) is not int or row['file_mode']!=0o600): raise ValueError('C_COPY_ACTION_READ_ROW_CHANGED')
            if row['original_sha256'] != selected[index]['expected_sha256']:
                raise ValueError('C_COPY_ACTION_SELECTED_INPUTS_CHANGED')
            originals.append(row['original_sha256']); read_operations.append(selected[index]['operation_id'])
        else:
            complete = False
            if row['original_sha256'] is not None or row['original_bytes'] is not None: raise ValueError('C_COPY_ACTION_FAILED_READ_UPGRADED')
    if originals != [a['original_sha256'] for a in reviewed['action_input_review']['actions']]:
        raise ValueError('C_COPY_ACTION_READ_ORIGINALS_CHANGED')
    actual_operations = [strict_json(base64.b64decode(raw,validate=True),limit=65536)['operation_id']
        for raw in source['action_originals']]
    if actual_operations != read_operations:
        raise ValueError('C_COPY_ACTION_SELECTED_OPERATION_CHANGED')
    return {**reviewed, 'schema': 'guard-sglang-copy-action-file-report/2', 'read_receipt_sha256': artifact.sha256,
        'selected_inputs_sha256': packet['selected_inputs_sha256'],
        'selected_metadata_file_count': len(selected), 'valid_metadata_file_count': len(originals),
        'all_selected_metadata_files_read': complete, 'reader_snapshots': [r['clock'] for r in packet['rows']],
        'failed_read_states': [r['read_state'] for r in packet['rows'] if r['read_state'] != 'READ_OK_VALID_ACTION'],
        'reader_time_is_action_writer_time': False, 'action_writer_authenticated': False}


def review_copy_action_owner_report(store, report_ref, evidence_ref, *, expected_metadata_owner_uid):
    """Compare existing protected read receipts with the selected metadata UID.

    This is a caller-selected file-owner boundary, not an issuer/recipient or
    credential authorization assertion. The original v2 report is unchanged.
    """
    if type(expected_metadata_owner_uid) is not int or expected_metadata_owner_uid < 0:
        raise ValueError('C_COPY_ACTION_EXPECTED_METADATA_OWNER_REQUIRED')
    reviewed = review_copy_action_file_report(store, report_ref, evidence_ref)
    report, plan, _ = _report_graph(store, report_ref)
    evd = _reader_for_report(store, report, plan, evidence_ref)
    raw, artifact = _original(store, evd, ARTIFACT, 512 * 1024)
    packet = strict_json(raw, limit=512 * 1024)
    successful = [row for row in packet['rows'] if row['read_state'] == 'READ_OK_VALID_ACTION']
    if any(row['owner_uid'] != expected_metadata_owner_uid for row in successful):
        raise ValueError('C_COPY_ACTION_METADATA_OWNER_SELECTION_CHANGED')
    return {**reviewed, 'schema': 'guard-sglang-copy-action-file-owner-report/1',
        'source_read_receipt_sha256': artifact.sha256,
        'selected_metadata_owner_uid': expected_metadata_owner_uid,
        'successful_metadata_owner_comparisons': len(successful),
        'all_selected_metadata_owners_match': reviewed['all_selected_metadata_files_read'],
        'selected_UID_is_issuer_or_recipient_authentication': False,
        'selected_UID_approval_verified': False}


def prepare_copy_action_file_inputs(*,check,env,policy,plan,attempt_id,target_sha256,prepared,actions,owner_uid,workdir):
    directory=Path(workdir)
    if not directory.is_absolute():raise ValueError('C_COPY_ACTION_INPUT_DIRECTORY_REQUIRED')
    _review(prepared,[],env=env,policy=policy)
    _scope(check,env,policy,plan,attempt_id,target_sha256,prepared)
    bodies={'policy':('copy-policy-original.json',canonical_json(policy.model_dump(mode='json'))),
        'selected_plan':('copy-selected-plan.json',canonical_json(plan.model_dump(mode='json'))),
        'prepared':('copy-prepared-original.json',canonical_json(prepared))}
    names=[name for name,raw in bodies.values()]+['copy-action-executor.json']
    outputs={name:directory/name for name in names}
    refs={key:{'path':str(outputs[name]),'sha256':sha256_hex(raw)} for key,(name,raw) in bodies.items()}
    config={'profile':PROFILE,**refs,'actions':deepcopy(actions),'owner_uid':owner_uid,
        'attempt_id':attempt_id,'target_sha256':target_sha256}
    executor=CopyActionFileExecutor(config) # Structural validation; no action file is read.
    if any(len(raw)>262144 for name,raw in bodies.values()):raise ValueError('C_COPY_ACTION_CONTROL_INPUT_BOUND')
    _directory(directory);prepare_log_outputs(directory,names)
    for name,raw in bodies.values():publish_log_original(outputs[name],raw)
    publish_log_original(outputs['copy-action-executor.json'],canonical_json(config))
    executor.prepare(check,env,policy.values['PLT-12'])
    return {'schema':'guard-sglang-copy-action-file-input-preparation/1','config':config,
        'config_sha256':sha256_hex(canonical_json(config)),'action_files_read':False,
        'credential_accessed':False,'actual_issuer_verified':False,'whole_check_verified':False}


def recipe_files():
    from .copy_action_originals import recipe_files as parent
    from .. import obs11_notices,obs11_notice_contract,obs11_originals
    from guard.adapters import vllm_file_read_sensor
    return parent() | {Path(__file__),*[Path(m.__file__) for m in
        (obs11_notices,obs11_notice_contract,obs11_originals,vllm_file_read_sensor)]}
