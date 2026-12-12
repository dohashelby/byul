"""Bind the selected OBS-03 log input to actual deployment originals.

The selected input pins only pre-existing installation/source metadata. This
module consumes the originals that the same selected attempt already produced:
the actual engine container identity and Kubernetes log binding, its read
receipts, and the protected sample window. Each logical original is reported
as bound, missing or inconsistent against the selected input.

Missing or inconsistent originals are reported as a cause-tagged FAIL, not as
NOT_RUN/ABORTED, and no object, verdict or report is changed. A loaded-module
emitter observation and an independent clock are still separate field
originals; their absence is preserved as an explicit cause.
"""
from pathlib import Path
import re

from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json

from .field_originals import _original, _report_graph, _reader_for_report, _result_for_report
from .log_collection import ARTIFACT as READS
from .log_kubernetes_reader import ARTIFACT as RECEIPTS, BINDING_ARTIFACT

CAPTURE = 'sglang-log-installation-capture.json'
STDOUT = 'sglang-log-installation-stdout.json'
OBLIGATIONS = 'sglang-log-runtime-original-obligations.json'
SAMPLE = 'log_samples.json'

SCHEMA = 'guard-sglang-obs03-runtime-original-join/1'
OBLIGATION_SCHEMA = 'guard-sglang-obs03-runtime-original-obligations/1'
PROFILE = 'sglang-selected-installed-log-runtime-originals/1'
LEGACY_PROFILE = 'sglang-selected-installed-log-originals/1'
CHECK = 'OBS-03'
ROLES = ('emitter', 'receive_path', 'clock')
REQUIRED = {
    'emitter': (CAPTURE, STDOUT),
    'receive_path': (BINDING_ARTIFACT, RECEIPTS),
    'clock': (RECEIPTS, SAMPLE),
}
LIMITS = {CAPTURE: 2 * 1024**2, STDOUT: 2 * 1024**2, OBLIGATIONS: 256 * 1024,
          READS: 256 * 1024, BINDING_ARTIFACT: 65536, RECEIPTS: 256 * 1024, SAMPLE: 16 * 1024**2}
MISSING = {'emitter': 'C_LOG_INSTALLED_EMITTER_ORIGINAL_MISSING',
           'receive_path': 'C_LOG_RECEIVE_PATH_ORIGINAL_MISSING',
           'clock': 'C_LOG_CLOCK_ORIGINAL_MISSING'}
INCONSISTENT = {'emitter': 'C_LOG_INSTALLED_EMITTER_ORIGINAL_INCONSISTENT',
                'receive_path': 'C_LOG_RECEIVE_PATH_ORIGINAL_INCONSISTENT',
                'clock': 'C_LOG_CLOCK_ORIGINAL_INCONSISTENT'}
LOADED_EMITTER_CAUSE = 'C_LOG_LOADED_EMITTER_ORIGINAL_MISSING'
INDEPENDENT_CLOCK_CAUSE = 'C_LOG_INDEPENDENT_CLOCK_ORIGINAL_MISSING'
OBLIGATION_CAUSE = 'C_LOG_RUNTIME_ORIGINAL_OBLIGATIONS_INCONSISTENT'
_READ_STATES = frozenset({'SOURCE_READ_RETURNED', 'SOURCE_READ_UNAVAILABLE'})


def runtime_original_declaration(profile):
    """Static input-side obligation: which runtime originals must be joined."""
    if profile not in (PROFILE, LEGACY_PROFILE):
        raise ValueError('C_LOG_RUNTIME_PROFILE_REQUIRED')
    return [{'role': role, 'artifacts': list(REQUIRED[role])} for role in ROLES]


def _present(evidence, name):
    return sum(1 for artifact in evidence.artifacts if artifact.name == name) == 1


def _one(store, evidence, name):
    if not _present(evidence, name):
        return None
    return _original(store, evidence, name, LIMITS[name])


def _cause(tags, code):
    if code not in tags:
        tags.append(code)


def _emit_identity(target):
    kubernetes = target.get('kubernetes') if type(target) is dict else None
    engine = kubernetes.get('engine') if type(kubernetes) is dict else None
    if type(engine) is not dict:
        return None
    keys = ('namespace', 'pod', 'pod_uid', 'container', 'container_id', 'image_id', 'image',
            'started_at', 'restart_count')
    value = {key: engine.get(key) for key in keys if key in engine}
    return value or None


def _emitter(store, evidence, target, prepared, tags):
    role = {'role': 'emitter', 'installed_source_metadata_bound': False,
            'loaded_emitter_original_present': False, 'engine_identity': _emit_identity(target),
            'cause_tags': []}
    capture = _one(store, evidence, CAPTURE)
    stdout = _one(store, evidence, STDOUT)
    if capture is None or stdout is None:
        role['state'] = 'MISSING'
        _cause(role['cause_tags'], MISSING['emitter'])
        _cause(tags, MISSING['emitter'])
    else:
        try:
            packet = strict_json(capture[0], limit=LIMITS[CAPTURE])
            if (type(packet) is not dict
                    or packet.get('schema') not in ('guard-sglang-log-installation-companion/1',
                                                    'guard-sglang-log-installation-companion/2')
                    or type(packet.get('prepared')) is not dict or type(packet.get('target')) is not dict
                    or type(packet.get('capture')) is not dict or 'raw_stdout' in packet['capture']
                    or packet.get('stdout_sha256') != sha256_hex(stdout[0])):
                raise ValueError
            from .log_installation import review_log_source_probe
            review = review_log_source_probe({**packet['capture'], 'raw_stdout': stdout[0]},
                env=store.resolve(evidence.environment), target=packet['target'], prepared=packet['prepared'])
            if (review != packet.get('review')
                    or review.get('selected_logging_file_metadata_match') is not True
                    or packet['prepared'] != prepared
                    or packet['target'].get('environment_ref') != prepared.get('environment_ref')):
                raise ValueError
            role.update(state='INSTALLED_SOURCE_METADATA_BOUND',
                installed_source_metadata_bound=True,
                preparation_sha256=sha256_hex(canonical_json(prepared)),
                target_sha256=prepared.get('target_sha256'),
                installed_source_rows_sha256=sha256_hex(canonical_json(review['source_files'])),
                installation_review_sha256=sha256_hex(canonical_json(review)),
                source_capture_sha256=capture[1].sha256, source_stdout_sha256=stdout[1].sha256)
        except (KeyError, TypeError, ValueError):
            role.update(state='INCONSISTENT')
            _cause(role['cause_tags'], INCONSISTENT['emitter'])
            _cause(tags, INCONSISTENT['emitter'])
    # Installed files are not proof that they are the loaded emitters in the
    # current engine process. Keep that separate field original explicit.
    _cause(role['cause_tags'], LOADED_EMITTER_CAUSE)
    _cause(tags, LOADED_EMITTER_CAUSE)
    role['cause_tags'] = sorted(set(role['cause_tags']))
    return role


def _receive(store, evidence, prepared, env, tags):
    role = {'role': 'receive_path', 'state': 'MISSING', 'cause_tags': []}
    binding = _one(store, evidence, BINDING_ARTIFACT)
    receipts = _one(store, evidence, RECEIPTS)
    if binding is None or receipts is None:
        _cause(role['cause_tags'], MISSING['receive_path'])
        _cause(tags, MISSING['receive_path'])
        return role
    try:
        document = strict_json(binding[0], limit=LIMITS[BINDING_ARTIFACT])
        packet = strict_json(receipts[0], limit=LIMITS[RECEIPTS])
        kubernetes = document.get('kubernetes') if type(document) is dict else None
        rows = packet.get('rows') if type(packet) is dict else None
        current = packet.get('schema') == 'guard-sglang-kubernetes-log-read-receipts/2'
        fixed = {'schema', 'preparation_sha256', 'environment_ref', 'target_sha256', 'attempt_id',
                 'source_transport_sha256', 'rows', 'source_kind', 'actual_source_authority_verified',
                 'independent_clock_verified', 'whole_check_verified'}
        preparation = sha256_hex(canonical_json(prepared))
        binding_sha = sha256_hex(canonical_json(kubernetes))
        if (type(document) is not dict or type(packet) is not dict
                or document.get('schema') != 'guard-sglang-kubernetes-log-binding-original/1'
                or not current
                or packet.get('schema') != 'guard-sglang-kubernetes-log-read-receipts/2'
                or set(packet) != (fixed | {'binding_original_sha256'} if current else fixed)
                or not current and 'binding_original_sha256' in packet
                or (current and packet.get('binding_original_sha256') != binding[1].sha256)
                or document.get('preparation_sha256') != preparation
                or document.get('target_sha256') != prepared.get('target_sha256')
                or document.get('attempt_id') != prepared.get('attempt_id')
                or packet.get('preparation_sha256') != preparation
                or packet.get('target_sha256') != prepared.get('target_sha256')
                or packet.get('attempt_id') != prepared.get('attempt_id')
                or packet.get('environment_ref') != prepared.get('environment_ref')
                or type(kubernetes) is not dict or type(rows) is not list or not 0 < len(rows) <= 16
                or any(packet.get(key) is not False for key in ('actual_source_authority_verified',
                    'independent_clock_verified', 'whole_check_verified'))):
            raise ValueError
        from guard.runtime import kubernetes_http as kube
        if (type(kubernetes.get('context')) is not str
                or re.fullmatch(r'[A-Za-z0-9._:@/-]{1,200}', kubernetes['context']) is None
                or type(kubernetes.get('run_id')) is not str
                or re.fullmatch(r'[a-z0-9][a-z0-9-]{0,62}', kubernetes['run_id']) is None):
            raise ValueError
        for side in ('engine', 'probe'):
            kube.validate_container_binding(kubernetes[side])
        engine = kubernetes['engine']
        if (engine['image'] != env.engine.image_digest
                or any(engine[key] == kubernetes['probe'][key]
                       for key in ('pod_uid', 'container_id', 'pod_ip'))):
            raise ValueError
        sources = prepared.get('source_inventory')
        if (type(sources) is not list or len(sources) != len(prepared.get('required_sources', []))
                or {source.get('id') for source in sources} != set(prepared.get('required_sources', []))
                or any(source.get('kind') == 'kubernetes_pod_logs' and source.get('role') == 'engine'
                       and source.get('container') != engine.get('container') for source in sources)):
            raise ValueError
        seen = set()
        for row in rows:
            keys = {'source_id', 'source_sha256', 'preparation_sha256', 'target_sha256', 'binding_sha256',
                    'window', 'started_ns', 'finished_ns', 'read_state', 'stdout_sha256', 'stdout_bytes',
                    'source_text_sha256', 'returncode', 'source_complete', 'original_binding_checks_returned',
                    'producer_authenticated', 'independent_clock_verified'}
            if (type(row) is not dict or set(row) != keys or row['source_id'] in seen
                    or row['read_state'] not in _READ_STATES
                    or row['source_sha256'] != sha256_hex(canonical_json(
                        next(source for source in sources if source.get('id') == row['source_id'])))
                    or row['preparation_sha256'] != preparation
                    or row['target_sha256'] != prepared.get('target_sha256')
                    or row['binding_sha256'] != binding_sha
                    or row['producer_authenticated'] is not False
                    or row['independent_clock_verified'] is not False
                    or type(row['started_ns']) is not int or type(row['finished_ns']) is not int
                    or not 0 <= row['started_ns'] <= row['finished_ns'] < 2**63):
                raise ValueError
            seen.add(row['source_id'])
            if (row['read_state'] == 'SOURCE_READ_RETURNED') \
                    and (row['source_complete'] is not True or row['original_binding_checks_returned'] is not True
                         or type(row['stdout_bytes']) is not int or not 0 <= row['stdout_bytes'] <= 65536
                         or any(type(row[key]) is not str or re.fullmatch('[0-9a-f]{64}', row[key]) is None
                                for key in ('stdout_sha256', 'source_text_sha256'))):
                raise ValueError
        required = {source['id'] for source in sources
                    if source.get('kind') == 'kubernetes_pod_logs' and source.get('role') == 'engine'}
        if not required or not required <= seen:
            raise ValueError
        role.update(state='BOUND', binding_original_sha256=binding[1].sha256,
            read_receipts_sha256=receipts[1].sha256,
            transport_sha256=packet.get('source_transport_sha256'),
            binding_sha256=binding_sha,
            source_ids=sorted(seen),
            engine_container_id_sha256=sha256_hex((engine.get('container_id') or '').encode()),
            engine_image_id=engine.get('image_id'),
            binding_original_correlated=True,
            original_binding_checks_returned=all(row['original_binding_checks_returned'] is True
                for row in rows if row['read_state'] == 'SOURCE_READ_RETURNED'),
            all_returned_sources_complete=all(row['source_complete'] is True
                for row in rows if row['read_state'] == 'SOURCE_READ_RETURNED'))
    except (KeyError, TypeError, ValueError, StopIteration):
        role.update(state='INCONSISTENT')
        _cause(role['cause_tags'], INCONSISTENT['receive_path'])
        _cause(tags, INCONSISTENT['receive_path'])
    role['cause_tags'] = sorted(set(role['cause_tags']))
    return role


def _clock(store, evidence, prepared, tags):
    role = {'role': 'clock', 'state': 'MISSING', 'cause_tags': []}
    receipts = _one(store, evidence, RECEIPTS)
    sample = _one(store, evidence, SAMPLE)
    if receipts is None or sample is None:
        _cause(role['cause_tags'], MISSING['clock'])
        _cause(tags, MISSING['clock'])
        _cause(role['cause_tags'], INDEPENDENT_CLOCK_CAUSE)
        _cause(tags, INDEPENDENT_CLOCK_CAUSE)
        role['cause_tags'] = sorted(set(role['cause_tags']))
        return role
    try:
        packet = strict_json(receipts[0], limit=LIMITS[RECEIPTS])
        document = strict_json(sample[0], limit=LIMITS[SAMPLE])
        sample_value = document.get('capture') if type(document) is dict else None
        rows = packet.get('rows') if type(packet) is dict else None
        if (type(sample_value) is not dict or type(rows) is not list or not rows
                or packet.get('preparation_sha256') != sha256_hex(canonical_json(prepared))
                or packet.get('target_sha256') != prepared.get('target_sha256')
                or packet.get('attempt_id') != prepared.get('attempt_id')
                or sample_value.get('window') != rows[0].get('window')
                or any(capture.get('window') != sample_value.get('window')
                       for capture in sample_value.get('captures', []))
                or any(type(row.get('controller_read_interval_ns')) is not list
                       and type(row.get('started_ns')) is not int
                       for row in rows)):
            raise ValueError
        intervals = []
        for row in rows:
            if 'controller_read_interval_ns' in row:
                interval = row['controller_read_interval_ns']
                if (type(interval) is not list or len(interval) != 2
                        or any(type(value) is not int for value in interval)
                        or not 0 <= interval[0] <= interval[1]):
                    raise ValueError
                if 'started_ns' in row or 'finished_ns' in row:
                    if (type(row.get('started_ns')) is not int or type(row.get('finished_ns')) is not int
                            or not interval[0] <= row['started_ns'] <= row['finished_ns'] <= interval[1]):
                        raise ValueError
            else:
                interval = [row['started_ns'], row['finished_ns']]
                if (any(type(value) is not int for value in interval)
                        or not 0 <= interval[0] <= interval[1]):
                    raise ValueError
            intervals.append(interval)
        analysis = sample_value.get('analysis')
        gaps = analysis.get('log_coverage_gaps') if type(analysis) is dict else None
        if (type(gaps) is not list
                or any(type(gap) is not str or 'outside or has an invalid capture timestamp' in gap
                       for gap in gaps)):
            raise ValueError
        role.update(state='BOUND', window=dict(sample_value['window']),
            windows_sha256=sha256_hex(canonical_json(sample_value['window'])),
            read_intervals_ns=intervals,
            source_ids=sorted(row['source_id'] for row in rows if type(row.get('source_id')) is str))
    except (KeyError, TypeError, ValueError):
        role.update(state='INCONSISTENT')
        _cause(role['cause_tags'], INCONSISTENT['clock'])
        _cause(tags, INCONSISTENT['clock'])
    _cause(role['cause_tags'], INDEPENDENT_CLOCK_CAUSE)
    _cause(tags, INDEPENDENT_CLOCK_CAUSE)
    role['cause_tags'] = sorted(set(role['cause_tags']))
    return role


def _selected_input(store, evidence):
    capture = _one(store, evidence, CAPTURE)
    stdout = _one(store, evidence, STDOUT)
    reads = _one(store, evidence, READS)
    if capture is None or stdout is None:
        if reads is None:
            return None
        packet = strict_json(reads[0], limit=LIMITS[READS])
        prepared = packet.get('preparation') if type(packet) is dict else None
        if (type(packet) is not dict
                or packet.get('schema') != 'guard-sglang-log-source-receipts/1'
                or type(prepared) is not dict
                or prepared.get('schema') != 'guard-sglang-log-collection-preparation/1'
                or prepared.get('check_id') != CHECK
                or prepared.get('environment_ref') != evidence.environment.model_dump(mode='json')
                or prepared.get('attempt_id') != evidence.execution.attempt_id):
            raise ValueError('C_LOG_RUNTIME_SELECTED_INPUT_CHANGED')
        return {'packet': None, 'prepared': prepared, 'target': None, 'capture': None, 'stdout': None,
                'capture_artifact': None, 'stdout_artifact': None}
    packet = strict_json(capture[0], limit=LIMITS[CAPTURE])
    if (type(packet) is not dict or type(packet.get('prepared')) is not dict
            or type(packet.get('target')) is not dict or type(packet.get('capture')) is not dict
            or 'raw_stdout' in packet['capture']
            or packet.get('stdout_sha256') != sha256_hex(stdout[0])):
        raise ValueError('C_LOG_RUNTIME_SELECTED_INPUT_CHANGED')
    if reads is not None:
        receipts = strict_json(reads[0], limit=LIMITS[READS])
        if (type(receipts) is not dict
                or receipts.get('schema') != 'guard-sglang-log-source-receipts/1'
                or receipts.get('preparation') != packet['prepared']):
            raise ValueError('C_LOG_RUNTIME_SELECTED_INPUT_CHANGED')
    return {'packet': packet, 'prepared': packet['prepared'], 'target': packet['target'],
            'capture': capture[0], 'stdout': stdout[0],
            'capture_artifact': capture[1], 'stdout_artifact': stdout[1]}


def _obligations(store, evidence, prepared, tags):
    if not _present(evidence, OBLIGATIONS):
        return {'declared': False, 'state': 'NOT_DECLARED', 'cause_tags': []}
    try:
        raw, artifact = _one(store, evidence, OBLIGATIONS)
        packet = strict_json(raw, limit=LIMITS[OBLIGATIONS])
        required = runtime_original_declaration(PROFILE)
        if (type(packet) is not dict or packet.get('schema') != OBLIGATION_SCHEMA
                or packet.get('check_id') != CHECK
                or packet.get('preparation_sha256') != sha256_hex(canonical_json(prepared))
                or packet.get('target_sha256') != prepared.get('target_sha256')
                or packet.get('attempt_id') != prepared.get('attempt_id')
                or packet.get('required') != required
                or type(packet.get('observed')) is not list):
            raise ValueError
        observed = []
        for row in packet['observed']:
            if (type(row) is not dict or row.get('role') not in ROLES
                    or set(row) != {'role', 'artifacts'}
                    or type(row.get('artifacts')) is not list
                    or len(row['artifacts']) != len(REQUIRED[row['role']])):
                raise ValueError
            for item, name in zip(row['artifacts'], REQUIRED[row['role']]):
                matches = [artifact for artifact in evidence.artifacts if artifact.name == name]
                present = len(matches) == 1
                if (type(item) is not dict or set(item) != {'name', 'present', 'sha256'}
                        or item['name'] != name or item['present'] is not present
                        or present and (item['sha256'] != matches[0].sha256)
                        or not present and item['sha256'] is not None):
                    raise ValueError
            observed.append(row)
        if {row['role'] for row in observed} != set(ROLES):
            raise ValueError
        derived = sorted({MISSING[row['role']] for row in observed
                          for name in REQUIRED[row['role']] if not _present(evidence, name)})
        if (packet.get('cause_tags') != derived
                or packet.get('state') != ('FAIL' if derived else 'OBSERVED')
                or packet.get('whole_check_verified') is not False):
            raise ValueError
        return {'declared': True, 'state': packet['state'], 'cause_tags': derived,
                'obligations_sha256': artifact.sha256}
    except (KeyError, TypeError, ValueError):
        _cause(tags, OBLIGATION_CAUSE)
        return {'declared': True, 'state': 'INCONSISTENT', 'cause_tags': [OBLIGATION_CAUSE]}


def review_runtime_log_originals(store, report_ref, evidence_ref):
    """Cause-tagged join; absent runtime originals do not raise or abort."""
    report, plan, results = _report_graph(store, report_ref)
    evidence = _reader_for_report(store, report, plan, evidence_ref)
    result = _result_for_report(report, results, evidence)
    env = store.resolve(evidence.environment)
    if (evidence.check_id != CHECK or not plan.item(CHECK).selected
            or evidence.environment not in plan.inputs.environments
            or type(evidence.execution.attempt_id) is not str or not evidence.execution.attempt_id):
        raise ValueError('C_LOG_RUNTIME_SCOPE_CHANGED')
    tags = []
    try:
        selected = _selected_input(store, evidence)
        selected_error = None
    except ValueError:
        selected = None
        selected_error = INCONSISTENT['emitter']
        _cause(tags, selected_error)
    if selected is None:
        emitter_causes = [LOADED_EMITTER_CAUSE]
        if selected_error is not None:
            emitter_causes.append(selected_error)
        else:
            emitter_causes.append(MISSING['emitter'])
            _cause(tags, MISSING['emitter'])
        emitter = {'role': 'emitter', 'state': 'MISSING' if selected_error is None else 'INCONSISTENT',
                   'installed_source_metadata_bound': False,
                   'loaded_emitter_original_present': False,
                   'cause_tags': sorted(emitter_causes)}
        _cause(tags, LOADED_EMITTER_CAUSE)
        receive = {'role': 'receive_path', 'state': 'MISSING',
                   'cause_tags': [MISSING['receive_path']]}
        clock = {'role': 'clock', 'state': 'MISSING',
                 'cause_tags': sorted([MISSING['clock'], INDEPENDENT_CLOCK_CAUSE])}
        _cause(tags, MISSING['receive_path'])
        _cause(tags, MISSING['clock'])
        _cause(tags, INDEPENDENT_CLOCK_CAUSE)
        obligations = {'declared': False, 'state': 'NOT_DECLARED', 'cause_tags': []}
        selected_sha, preparation, target_sha = None, None, None
    else:
        prepared = selected['prepared']
        emitter = _emitter(store, evidence, selected['target'], prepared, tags)
        receive = _receive(store, evidence, prepared, env, tags)
        clock = _clock(store, evidence, prepared, tags)
        obligations = _obligations(store, evidence, prepared, tags)
        selected_sha = selected['capture_artifact'].sha256 if selected['capture_artifact'] is not None else None
        preparation = sha256_hex(canonical_json(prepared))
        target_sha = prepared.get('target_sha256')
    cause_tags = sorted(set(tags))
    return {'schema': SCHEMA, 'check_id': CHECK, 'version': env.engine.version,
        'source_report_ref': report.ref().model_dump(mode='json'),
        'reader_evidence_ref': evidence.ref().model_dump(mode='json'),
        'plan_ref': plan.ref().model_dump(mode='json'),
        'policy_ref': plan.inputs.policy.model_dump(mode='json'),
        'environment_ref': env.ref().model_dump(mode='json'),
        'side': evidence.side.value, 'attempt_id': evidence.execution.attempt_id,
        'original_security_verdict': result.verdicts.security.value,
        'selected_input': {'artifact_sha256': selected_sha, 'preparation_sha256': preparation,
            'target_sha256': target_sha},
        'originals': {'emitter': emitter, 'receive_path': receive, 'clock': clock},
        'runtime_original_obligations': obligations,
        'state': 'FAIL' if cause_tags else 'BOUND_WITH_DECLARED_LIMITS',
        'cause_tags': cause_tags,
        'selected_input_connected': all(row['state'].startswith(('BOUND', 'INSTALLED'))
            for row in (emitter, receive, clock)),
        'loaded_emitter_original_present': False, 'independent_clock_original_present': False,
        'whole_check_verified': False}


def check_runtime_original_obligations(required, artifacts, *, prepared, env):
    """Input-side declaration checked against the selected run's artifacts."""
    if required != runtime_original_declaration(PROFILE):
        raise ValueError('C_LOG_RUNTIME_ORIGINALS_DECLARATION_REQUIRED')
    if (type(prepared) is not dict or type(prepared.get('environment_ref')) is not dict
            or prepared['environment_ref'] != env.ref().model_dump(mode='json')
            or type(prepared.get('target_sha256')) is not str
            or re.fullmatch('[0-9a-f]{64}', prepared['target_sha256']) is None
            or type(prepared.get('policy_values_sha256')) is not str
            or re.fullmatch('[0-9a-f]{64}', prepared['policy_values_sha256']) is None
            or type(prepared.get('attempt_id')) is not str or not prepared['attempt_id']):
        raise ValueError('C_LOG_RUNTIME_ORIGINALS_SCOPE_CHANGED')
    names = {}
    for artifact in artifacts:
        name = getattr(artifact, 'name', None)
        if type(name) is not str:
            raise ValueError('C_LOG_RUNTIME_ORIGINALS_ARTIFACT_INVALID')
        names.setdefault(name, []).append(artifact)
    observed, missing = [], []
    for row in required:
        role = row['role']
        rows = []
        for name in row['artifacts']:
            matches = names.get(name, [])
            present = len(matches) == 1
            if not present:
                missing.append(name)
            rows.append({'name': name, 'present': present,
                'sha256': sha256_hex(matches[0].path.read_bytes()) if present else None})
        observed.append({'role': role, 'artifacts': rows})
    cause_tags = sorted({MISSING[row['role']] for row in required
                         for name in row['artifacts'] if name in missing})
    return {'schema': OBLIGATION_SCHEMA, 'check_id': CHECK, 'version': env.engine.version,
        'attempt_id': prepared['attempt_id'], 'target_sha256': prepared['target_sha256'],
        'preparation_sha256': sha256_hex(canonical_json(prepared)),
        'policy_values_sha256': prepared['policy_values_sha256'],
        'required': required, 'observed': observed, 'missing_artifacts': sorted(set(missing)),
        'cause_tags': cause_tags, 'state': 'FAIL' if cause_tags else 'OBSERVED',
        'selected_input_declared': True, 'whole_check_verified': False}


def recipe_files():
    from pathlib import Path
    from . import field_originals, log_collection, log_installation, log_kubernetes_reader, log_installed_execution
    return {Path(__file__)} | {Path(module.__file__) for module in (
        field_originals, log_collection, log_installation, log_kubernetes_reader, log_installed_execution)}
