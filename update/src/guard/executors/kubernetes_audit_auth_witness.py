"""Keep a source-bound authentication witness beside an existing record snapshot."""
from pathlib import Path

from guard.adapters.engine_provider import get_provider
from guard.collectors.owned_profiler import collect
from guard.models import canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_http import KubernetesHTTP, REQUEST_BINDING_PROFILE
from .base import DraftArtifact
from .lifecycle_common_input_consumption import _read


SLOTS = {'OBS-01': 'obs01', 'PLT-12': 'plt12'}


def prepare(check, env, path, *, expected_sha256=None):
    if check.id not in SLOTS or env.engine.name != 'sglang' or type(path) is not str or not path:
        raise ValueError('SGLANG_AUDIT_AUTH_WITNESS_SCOPE_INVALID')
    expected = None if expected_sha256 is None else {'path': str(Path(path).absolute()), 'sha256': expected_sha256}
    try:
        document, digest = _read(path, expected_file=expected)
        slot = SLOTS[check.id]
        strategy = get_provider(env.engine.name).evidence_contract('audit_auth_candidate_collection', env,
            document, slot, 'seal')
    except (KeyError, TypeError, ValueError, OSError):
        raise ValueError('SGLANG_AUDIT_AUTH_WITNESS_PREPARED_UNVERIFIED') from None
    return slot, document['audit_auth'][slot]['session'], digest, strategy


def attach(draft, *, check, env, workdir, settings, prepared_path, prepared, target_sha256, end, runner):
    slot, session, prepared_sha256, strategy = prepared
    diagnostic, native = None, None
    try:
        target, file_sha256 = _read(settings['target'])
        if (target.get('lab') is not False or target.get('synthetic') is True
                or sha256_hex(canonical_json(target)) != target_sha256):
            raise ValueError('SGLANG_AUDIT_AUTH_WITNESS_TARGET_UNVERIFIED')
        transport = KubernetesHTTP(target, env, runner=runner, duration=min(60, (end - utcnow()).total_seconds()),
            binary=settings.get('kubectl_binary', 'kubectl'), profile=REQUEST_BINDING_PROFILE)
        packet = collect(transport, strategy, target=target, target_sha256=target_sha256, kind='audit-auth')
        for path, digest in ((settings['target'], file_sha256), (prepared_path, prepared_sha256)):
            _read(path, expected_file={'path': str(Path(path).absolute()), 'sha256': digest})
        if (utcnow() > end or packet['target_sha256'] != target_sha256
                or packet['environment_ref'] != env.ref().model_dump(mode='json')
                or packet['projection']['slot'] != slot or packet['projection']['session'] != session):
            raise ValueError('SGLANG_AUDIT_AUTH_WITNESS_BINDING_UNVERIFIED')
        native = packet
        if native['projection']['auth_call_metadata_collected'] is not True:
            diagnostic = 'SGLANG_AUDIT_AUTH_WITNESS_CALL_UNAVAILABLE'
    except (KeyError, OSError, RuntimeError, TypeError, ValueError):
        diagnostic = 'SGLANG_AUDIT_AUTH_WITNESS_UNAVAILABLE'
    artifact = {'schema': 'guard-sglang-audit-auth-companion/1', 'check_id': check.id,
        'environment_ref': env.ref().model_dump(mode='json'), 'target_sha256': target_sha256,
        'prepared_file_sha256': prepared_sha256, 'slot': slot, 'session': session,
        'native': native, 'diagnostic': diagnostic, 'audit_record_delivery_verified': False,
        'copy_treatment_verified': False, 'runtime_qualified': False, 'gpu_execution': False}
    path = workdir / 'audit-auth-witness.json'
    try:
        workdir.mkdir(parents=True, exist_ok=True)
        with path.open('xb') as stream:
            stream.write(canonical_json(artifact))
    except OSError:
        draft.cleanup_errors.append('SGLANG_AUDIT_AUTH_WITNESS_ARTIFACT_UNAVAILABLE')
    else:
        draft.artifacts.append(DraftArtifact(name=path.name, path=path, collector='required_event_record/sglang-audit-auth'))
    draft.finished_at = utcnow()
    return draft
