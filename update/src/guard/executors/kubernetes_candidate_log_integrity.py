"""Fixed body-ID trials, current owned recording and bounded raw log projection."""
from pathlib import Path
import uuid

from guard.adapters.engine_provider import get_provider
from guard.collectors.file import load_bounded_json
from guard.collectors.installed_sources import capture as capture_sources
from guard.collectors.owned_log_window import OwnedLogWindow
from guard.collectors.owned_profiler import collect, verify_sources
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.report.candidate_log_values import render_values, verify_values
from guard.runtime.kubernetes_candidate_log import KubernetesCandidateLogHTTP, NORMAL_CASES
from guard.runtime.kubernetes_http import KubernetesBindingError
from .base import DraftArtifact, EvidenceDraft
from .log_integrity import LogIntegrityExecutor

OPTION = 'candidate_log_integrity_only'
NORMAL_OPTION = 'candidate_log_normal_only'
NORMAL_ATTACH_OPTION = 'candidate_log_normal_attach'


class KubernetesCandidateLogIntegrityExecutor:
    name = 'log_integrity'
    version = '0.1.0+k8s-candidate-json-handler'

    def __init__(self, cfg, *, runner=None, expected_target_sha256=None):
        self.cfg, self.runner, self.expected_target_sha256 = cfg, runner, expected_target_sha256

    def validate_policy(self, check, values):
        if (check.id != 'OBS-09' or check.executor != self.name
                or self.cfg.get(OPTION) is not True
                or (NORMAL_OPTION in self.cfg and self.cfg[NORMAL_OPTION] is not True)
                or (NORMAL_ATTACH_OPTION in self.cfg and (self.cfg.get(NORMAL_OPTION) is not True
                    or self.cfg[NORMAL_ATTACH_OPTION] is not True))
                or set(self.cfg) - {OPTION, NORMAL_OPTION, NORMAL_ATTACH_OPTION, 'target', 'prepared', 'kubectl_binary',
                                    'max_duration_seconds', 'request_timeout'}):
            raise ValueError('CANDIDATE_LOG_INTEGRITY_MODE_UNSUPPORTED')
        LogIntegrityExecutor.validate_policy(self, check, values)
        if self.cfg.get('request_timeout', 30) > 30:
            raise ValueError('CANDIDATE_LOG_INTEGRITY_TIMEOUT_UNSUPPORTED')

    def run(self, check, env, values, adapter, workdir):
        self.validate_policy(check, values)
        target, prepared = (load_bounded_json(self.cfg[key]) for key in ('target', 'prepared'))
        target_sha, prepared_sha = (sha256_hex(canonical_json(value)) for value in (target, prepared))
        if self.expected_target_sha256 is not None and self.expected_target_sha256 != target_sha:
            raise ValueError('CANDIDATE_LOG_INTEGRITY_BINDING_INVALID')
        provider = get_provider(env.engine.name)
        normal_only = self.cfg.get(NORMAL_OPTION) is True
        normal_attach = self.cfg.get(NORMAL_ATTACH_OPTION) is True
        strategy = provider.evidence_contract('candidate_log_integrity_control', env, prepared,
                                              self.cfg['prepared'], normal_only)
        http = {**strategy['http'], 'cases': NORMAL_CASES} if normal_only else strategy['http']
        transport = KubernetesCandidateLogHTTP(target, env, strategy=http, runner=self.runner,
            duration=self.cfg.get('max_duration_seconds', 180), binary=self.cfg.get('kubectl_binary', 'kubectl'))
        window, started, token = OwnedLogWindow(transport), utcnow(), uuid.uuid4().hex
        trials, diagnostics, cleanup = [], [], []
        source_before = private_before = native = capture = projection = None
        ready = False
        try:
            source_before = verify_sources(transport, strategy['collection'], target=target, target_sha256=target_sha)
            packet = capture_sources(transport, strategy['preflight_profile'], target_sha256=target_sha)
            if packet['binding_sha256'] != source_before['binding_sha256']: raise ValueError
            private_before = strategy['validate_preflight'](packet['inventory'])
            if not normal_only:
                window.start()
            elif normal_attach:
                try:
                    window.start()
                except (KubernetesBindingError, OSError, ValueError):
                    diagnostics.append('CANDIDATE_LOG_NORMAL_ATTACH_UNAVAILABLE')
            ready = True
        except Exception:
            diagnostics.append('CANDIDATE_LOG_SOURCE_PRIVATE_OR_ATTACH_UNAVAILABLE')
        since = utcnow().isoformat()
        try:
            for case in http['cases']:
                trial = {'case_id': case, 'attempted': False, 'normal_shape_verified': False,
                         'response_id_matches_body': False, 'rid_hmac_sha256': None}
                trials.append(trial)
                if not ready: continue
                try:
                    trial['rid_hmac_sha256'] = strategy['fingerprint'](case, token)
                    trial['attempted'] = True
                    trial.update(transport.perform(case, token, self.cfg.get('request_timeout', 30)))
                except Exception:
                    diagnostics.append('CANDIDATE_LOG_TRIAL_UNAVAILABLE:' + case)
            until = utcnow().isoformat()
            if ready:
                capture = window.finish(since, until, cri_only=normal_only)
                projection = strategy['project_capture'](capture['text'].encode('utf-8'), {'since': since, 'until': until})
                # Text stays transient. Retain only bounded projection/receipts.
                capture = {k: value for k, value in capture.items() if k not in {'text', 'stderr_text'}}
                native_diagnostics = []
                try:
                    native = collect(transport, strategy['collection'], target=target, target_sha256=target_sha,
                                     kind='log-integrity', diagnostics=native_diagnostics)
                except Exception:
                    # The CRI read verified container identity before and after the read.
                    # Keep that partial evidence independently of the native reader.
                    diagnostics.extend(['CANDIDATE_LOG_NATIVE_COLLECTION_UNAVAILABLE', *native_diagnostics])
                if native is not None and native['binding_sha256'] != source_before['binding_sha256']: raise ValueError
                if sha256_hex(canonical_json(load_bounded_json(self.cfg['prepared']))) != prepared_sha: raise ValueError
        except Exception:
            native, projection, capture = None, None, None
            diagnostics.append('CANDIDATE_LOG_RAW_OR_SEALED_COLLECTION_UNAVAILABLE')
        finally:
            try: window.close()
            except Exception: cleanup.append('CANDIDATE_LOG_ATTACH_CLEANUP_UNVERIFIED')
        report = transport.report()
        cleanup.extend(report['cleanup_errors'])
        bounded_capture = bool(capture and capture.get('returncode') == 0
            and not any(capture.get(k) for k in ('truncated', 'timed_out', 'stderr_present')))
        capture_ok = bounded_capture and capture.get('source_complete') is True
        cri_window_ok = bool(normal_only and capture and capture.get('returncode') == 0
            and capture.get('cri_window_complete') is True
            and not any(capture.get(key) for key in ('truncated', 'timed_out', 'cri_stderr_present')))
        raw_source = window.report()
        if normal_attach and raw_source.get('attach_permission_denied') is True:
            diagnostics.append('CANDIDATE_LOG_ATTACH_PERMISSION_DENIED')
        analysis = provider.evidence_contract('candidate_log_integrity_analysis', projection or {'events': [], 'gaps': []},
                                               native, trials, capture_ok, values)
        gaps = set(analysis['gaps']) | set(diagnostics)
        if normal_only:
            gaps.add('normal_log_evidence_scope')
        analysis['gaps'] = sorted(gaps)
        analysis['observations']['log_coverage_gaps']['value'] = analysis['gaps']
        analysis['observations']['log_required_trusted_fields'] = {
            'value': list(values['required_trusted_fields']), 'collected': True}
        display = render_values(analysis['display_rows'])
        display_bytes = display.encode('utf-8')
        display_path = Path(workdir) / 'log-integrity-candidate.html'
        display_verified = False
        try:
            display_path.parent.mkdir(parents=True, exist_ok=True)
            with display_path.open('xb') as stream:
                stream.write(display_bytes)
            with display_path.open('rb') as stream:
                display_verified = (stream.read(len(display_bytes) + 1) == display_bytes
                                    and verify_values(display, analysis['display_rows']))
        except OSError:
            cleanup.append('CANDIDATE_LOG_ARTIFACT_UNAVAILABLE:' + display_path.name)
        if not display_verified:
            cleanup.append('CANDIDATE_LOG_DISPLAY_UNVERIFIED')
            analysis['observations']['log_display_verified'] = {'value': None, 'collected': False}
        summary = {'profile': 'candidate-json-handler-log-integrity/1', 'trials': trials,
            'source_before': source_before, 'private_before': private_before, 'native': native,
            'capture': capture, 'raw_source': raw_source, 'projection': projection, 'analysis': analysis,
            'transport': report, 'environment_sha256': env.ref().sha256, 'target_sha256': target_sha,
            'prepared_sha256': prepared_sha, 'saved_display_verified': display_verified,
            'saved_display_sha256': sha256_hex(display_bytes) if display_verified else None,
            'normal_observations_only': normal_only,
            **({'normal_raw_attach_requested': True} if normal_attach else {}),
            'native_producer_registered': False, 'whole_check_complete': False}
        artifacts = []
        collector = self.name + '/' + self.version
        summary_path = Path(workdir) / 'log-integrity-candidate.json'
        try:
            with summary_path.open('xb') as stream:
                stream.write(canonical_json(summary))
            artifacts.append(DraftArtifact(name=summary_path.name, path=summary_path, collector=collector))
        except OSError:
            cleanup.append('CANDIDATE_LOG_ARTIFACT_UNAVAILABLE:' + summary_path.name)
        if display_verified:
            artifacts.append(DraftArtifact(name=display_path.name, path=display_path, collector=collector))
        attempted = any(row['attempted'] for row in trials)
        normal = analysis['observations']['normal_controls']['value']
        evidence_complete = capture_ok
        if normal_only:
            evidence_complete = cri_window_ok and normal is True and (not normal_attach or capture_ok)
        incomplete = bool(diagnostics or cleanup or report['collection_gap'] or native is None or not evidence_complete)
        abort_reason = 'CANDIDATE_LOG_NORMAL_EVIDENCE_INCOMPLETE' if normal_only and incomplete else None
        return EvidenceDraft(status=ExecStatus.ABORTED if incomplete else ExecStatus.COMPLETED,
            abort_reason=abort_reason,
            data_origin=DataOrigin.EXAMPLE if transport.process_observation_origin == 'EXAMPLE' else DataOrigin.DECLARED,
            observations=analysis['observations'], normal_control={'attempted': attempted,
                'succeeded': normal if attempted else None, 'detail': 'Fixed body-ID/log correspondence; native candidate remains unqualified.'},
            challenges=[{'step': step, 'attempted': not normal_only and
                         all(row['attempted'] for row in trials if row['case_id'] in cases)}
                for step, cases in zip(check.challenge_steps, [('multiline',), ('cr', 'crlf'), ('reserved', 'html')])],
            artifacts=artifacts, cleanup_errors=cleanup, config={OPTION: True,
                **({NORMAL_OPTION: True} if normal_only else {}),
                **({NORMAL_ATTACH_OPTION: True} if normal_attach else {}), 'target_sha256': target_sha,
                'prepared_sha256': prepared_sha}, started_at=started, finished_at=utcnow())
