"""Opt-in installation-original companion to the existing OBS-03 executor."""
from copy import deepcopy
from pathlib import Path

from guard.executors.base import DraftArtifact
from guard.models import canonical_json, sha256_hex
from guard.runtime.bounded import strict_json
from .field_originals import _original, _report_graph, _reader_for_report
from .log_collection import prepare_log_outputs, publish_log_original, ARTIFACT as READS
from .log_file_execution import ExistingFileLogExecutor,KUBERNETES_ONLY_PROFILE
from .log_file_reader import review_existing_file_log_report, ARTIFACT as FILE_READS
from .log_installation import LIMIT, review_log_source_probe

CAPTURE = 'sglang-log-installation-capture.json'
STDOUT = 'sglang-log-installation-stdout.json'


class InstalledFileLogExecutor(ExistingFileLogExecutor):
    version = '0.1.0+sglang-installed-existing-log-files'

    def __init__(self, config, *, source_capture, runner=None):
        super().__init__(config, runner=runner)
        self.source_capture = deepcopy(source_capture)

    def prepare(self, check, env, values):
        args, originals, prepared = super().prepare(check, env, values)
        reviewed = review_log_source_probe(self.source_capture, env=env, target=args['target'], prepared=prepared)
        if reviewed['selected_logging_file_metadata_match'] is not True:
            raise ValueError('C_LOG_INSTALLATION_FILE_METADATA_UNVERIFIED')
        return args, originals, prepared

    def run(self, check, env, values, adapter, workdir):
        args, _, prepared = self.prepare(check, env, values)
        outputs = prepare_log_outputs(workdir, ['log_samples.json', READS, FILE_READS, CAPTURE, STDOUT])
        capture = deepcopy(self.source_capture)
        review = review_log_source_probe(capture, env=env, target=args['target'], prepared=prepared)
        packet = {'schema': 'guard-sglang-log-installation-companion/1',
            'prepared': prepared, 'target': args['target'], 'capture': {k: v for k, v in capture.items() if k != 'raw_stdout'},
            'stdout_sha256': sha256_hex(capture['raw_stdout']), 'review': review}
        if self.config['profile']==KUBERNETES_ONLY_PROFILE:
            packet.update(schema='guard-sglang-log-installation-companion/2',collector_profile=KUBERNETES_ONLY_PROFILE)
        body = canonical_json(packet)
        if len(body) > LIMIT:
            raise ValueError('C_LOG_INSTALLATION_COMPANION_LIMIT')
        draft = super().run(check, env, values, adapter, workdir)
        for name, body in ((STDOUT, capture['raw_stdout']), (CAPTURE, body)):
            publish_log_original(outputs[name], body)
            draft.artifacts.append(DraftArtifact(name=name, path=outputs[name], collector='sglang-log-installation/1'))
        return draft


def installed_file_log_executor(config, *, source_capture, runner=None):
    return InstalledFileLogExecutor(config, source_capture=source_capture, runner=runner)


def review_installed_file_log_report(store, report_ref, evidence_ref):
    report, plan, _ = _report_graph(store, report_ref)
    evd = _reader_for_report(store, report, plan, evidence_ref)
    raw, artifact = _original(store, evd, CAPTURE, LIMIT)
    stdout, _ = _original(store, evd, STDOUT, LIMIT)
    receipts, _ = _original(store, evd, READS, 256 * 1024)
    packet = strict_json(raw, limit=LIMIT)
    only_engine=type(packet) is dict and packet.get('schema')=='guard-sglang-log-installation-companion/2'
    fields={'schema', 'prepared', 'target', 'capture', 'stdout_sha256', 'review'}
    if (type(packet) is not dict or set(packet) != (fields|{'collector_profile'} if only_engine else fields)
            or (packet.get('collector_profile')!=KUBERNETES_ONLY_PROFILE if only_engine else packet['schema']!='guard-sglang-log-installation-companion/1')
            or packet['prepared'] != strict_json(receipts, limit=256 * 1024)['preparation']
            or packet['stdout_sha256'] != sha256_hex(stdout) or type(packet['capture']) is not dict
            or 'raw_stdout' in packet['capture']):
        raise ValueError('C_LOG_INSTALLATION_REPORT_ORIGINAL_CHANGED')
    if only_engine:
        sources=packet['prepared'].get('source_inventory') if type(packet['prepared']) is dict else None
        if (type(sources) is not list or len(sources)!=1 or type(sources[0]) is not dict
                or sources[0].get('kind')!='kubernetes_pod_logs' or sources[0].get('role')!='engine'):
            raise ValueError('C_LOG_INSTALLATION_REPORT_ORIGINAL_CHANGED')
        from .log_kubernetes_reader import review_kubernetes_log_report
        original=review_kubernetes_log_report(store,report_ref,evidence_ref)
    else:original=review_existing_file_log_report(store,report_ref,evidence_ref)
    env = store.resolve(evd.environment)
    review = review_log_source_probe({**packet['capture'], 'raw_stdout': stdout}, env=env,
        target=packet['target'], prepared=packet['prepared'])
    if review != packet['review'] or not review['selected_logging_file_metadata_match']:
        raise ValueError('C_LOG_INSTALLATION_REPORT_ORIGINAL_CHANGED')
    from .log_runtime_originals import review_runtime_log_originals
    runtime = review_runtime_log_originals(store, report_ref, evidence_ref)
    return {**original, 'schema': ('guard-sglang-installed-log-report-supplement/2' if only_engine
                                  else 'guard-sglang-installed-log-report-supplement/1'),
        'source_companion_sha256': artifact.sha256, 'installation_review': review,
        'runtime_originals_review': runtime,
        'same_attempt_target_source_metadata_and_log_receipts_correlated': True,
        'source_reader_is_log_emitter_verified': False, 'actual_loaded_log_emitters_verified': False,
        'whole_check_verified': False}


def recipe_files():
    from .log_installation import recipe_files as sources
    from .log_file_execution import recipe_files as executor
    from .log_kubernetes_reader import recipe_files as kubernetes
    from .log_runtime_originals import recipe_files as runtime
    return sources() | executor() | kubernetes() | runtime() | {Path(__file__)}
