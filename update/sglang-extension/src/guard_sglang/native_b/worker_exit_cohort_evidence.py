"""Lossless bounded structured cohort archive, including absent peer slots.

Private original bytes stay private; a valid JSON container is not a source,
generation, actor, policy or exit qualification. Existing overall archive
limits remain mandatory. No arbitrary stdout or exception text is accepted.
"""
import base64
from copy import deepcopy
from guard.models import canonical_json,sha256_hex

ENVELOPE={'source_before_sha256','source_after_sha256','stdin_sha256','binding_before_sha256','binding_after_sha256',
    'arm_raw','packet','transport_report','data_origin'}
PACKET={'schema','input_sha256','receipt_sha256','started_ns','finished_ns','arm_sha256','exit_between_monotonic_ns',
    'read_started_ns','read_finished_ns','directory_identity_after','file_identity_after','recording_sha256',
    'recording_bytes','recording_base64','gaps','current_actor_binding_after_exit_verified','writer_of_all_bytes_authenticated',
    'exit_cause_verified','cleanup_verified','whole_scope_complete'}


def _check(bundle):
    if (type(bundle) is not dict or set(bundle)!={'cohort','receipt','envelopes'}
            or type(bundle['envelopes']) is not list or not 1<=len(bundle['envelopes'])<=64):
        raise ValueError('SGLANG_WORKER_EXIT_ARCHIVE_INPUT_UNVERIFIED')
    for env in bundle['envelopes']:
        if env is None:continue
        if (type(env) is not dict or set(env)!=ENVELOPE or type(env['packet']) is not dict
                or set(env['packet'])!=PACKET):raise ValueError('SGLANG_WORKER_EXIT_ARCHIVE_STRUCTURED_INPUT_REQUIRED')


def encode_cohort_bundle(bundle):
    _check(bundle);value=deepcopy(bundle)
    for env in value['envelopes']:
        if env is None:continue
        raw=env['arm_raw']
        if raw is None:continue
        if type(raw) is not bytes or len(raw)>65536:raise ValueError('SGLANG_WORKER_EXIT_ARCHIVE_ARM_BOUND')
        env['arm_raw']={'schema':'guard-sglang-private-original-bytes/1','bytes':len(raw),
            'sha256':sha256_hex(raw),'base64':base64.b64encode(raw).decode()}
    return canonical_json(value)


def decode_cohort_bundle(raw):
    from .parser_evidence import _json
    value=_json(raw);_check(value)
    for env in value['envelopes']:
        if env is None or env['arm_raw'] is None:continue
        box=env['arm_raw']
        if (type(box) is not dict or set(box)!={'schema','bytes','sha256','base64'}
                or box['schema']!='guard-sglang-private-original-bytes/1' or type(box['bytes']) is not int
                or not 0<=box['bytes']<=65536 or type(box['base64']) is not str or len(box['base64'])>87384):
            raise ValueError('SGLANG_WORKER_EXIT_ARCHIVE_ARM_UNVERIFIED')
        try:original=base64.b64decode(box['base64'],validate=True)
        except (ValueError,TypeError):raise ValueError('SGLANG_WORKER_EXIT_ARCHIVE_ARM_UNVERIFIED') from None
        if (len(original)!=box['bytes'] or sha256_hex(original)!=box['sha256']
                or base64.b64encode(original).decode()!=box['base64']):
            raise ValueError('SGLANG_WORKER_EXIT_ARCHIVE_ARM_UNVERIFIED')
        env['arm_raw']=original
    return value
