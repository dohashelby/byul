"""Explicit live target identity/freshness, without changing original bytes.

Default callers still compare the complete canonical target hash. This mode
requires an independently verified initial full reference and actual freshness
configuration receipts. It does not authenticate either reference itself.
"""
from dataclasses import dataclass,field
from datetime import datetime,timezone
import json,math,re
from .sglang_reuse_a_send_wait import canonical_json,sha256_hex,_hash

STABLE=('registration','target_id','instance_id','instance_state','verification_state',
        'pod_uid','container_id','restart_count','image_digest')
KEYS=set(STABLE)|{'last_confirmed_at'}
TIME=re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})')


def _time(value):
    if type(value) is not str or len(value)>40 or not TIME.fullmatch(value):raise ValueError('SGLANG_LIVE_TARGET_TIME_INVALID')
    try:
        result=datetime.fromisoformat(value.replace('Z','+00:00'))
        if result.utcoffset() is None:raise ValueError()
        return result.astimezone(timezone.utc)
    except ValueError:raise ValueError('SGLANG_LIVE_TARGET_TIME_INVALID') from None


def _target(value):
    if type(value) is not dict or set(value)!=KEYS:return False
    if any(value[k]!='ok' for k in ('registration','instance_state','verification_state')):return False
    for name in ('target_id','instance_id','pod_uid','container_id'):
        text=value[name]
        if type(text) is not str or not 0<len(text)<=512 or any(ord(c)<32 or ord(c)==127 for c in text):return False
    return (type(value['restart_count']) is int and 0<=value['restart_count']<=2**31-1
        and type(value['image_digest']) is str and re.fullmatch('sha256:[0-9a-f]{64}',value['image_digest']) is not None)


@dataclass(frozen=True)
class SglangReuseALiveTargetIdentity:
    reference_json:bytes=field(repr=False)
    confirmation_max_age_seconds:float
    reference_verification_receipt_sha256:str
    freshness_policy_receipt_sha256:str

    def __post_init__(self):
        if (type(self.reference_json) is not bytes or not 0<len(self.reference_json)<=8192
                or type(self.confirmation_max_age_seconds) not in (int,float)
                or not math.isfinite(self.confirmation_max_age_seconds) or self.confirmation_max_age_seconds<=0
                or not _hash(self.reference_verification_receipt_sha256) or not _hash(self.freshness_policy_receipt_sha256)):
            raise ValueError('SGLANG_LIVE_TARGET_CONFIGURATION_INVALID')
        def pairs(items):
            result={}
            for key,value in items:
                if key in result:raise ValueError('SGLANG_LIVE_TARGET_REFERENCE_INVALID')
                result[key]=value
            return result
        try:
            value=json.loads(self.reference_json,object_pairs_hook=pairs,
                parse_constant=lambda _:(_ for _ in ()).throw(ValueError()))
            if not _target(value):raise ValueError()
            _time(value['last_confirmed_at'])
        except (ValueError,TypeError,UnicodeError):raise ValueError('SGLANG_LIVE_TARGET_REFERENCE_INVALID') from None

    def _reference(self):return json.loads(self.reference_json)

    @property
    def reference_sha256(self):return sha256_hex(canonical_json(self._reference()))

    def descriptor(self):
        reference=self._reference()
        return dict(schema='guard-sglang-live-target-identity/1',reference_sha256=self.reference_sha256,
            stable_identity_sha256=sha256_hex(canonical_json({k:reference[k] for k in STABLE})),
            confirmation_max_age_seconds=self.confirmation_max_age_seconds,
            reference_verification_receipt_sha256=self.reference_verification_receipt_sha256,
            freshness_policy_receipt_sha256=self.freshness_policy_receipt_sha256,
            original_target_bytes_rewritten=False,source_qualified=False)

    def matches(self,target,*,expected_reference_sha256,recorded_at):
        if expected_reference_sha256!=self.reference_sha256 or not _target(target):return False
        reference=self._reference()
        if any(type(target[k]) is not type(reference[k]) or target[k]!=reference[k] for k in STABLE):return False
        try:
            confirmed=_time(target['last_confirmed_at']);record=_time(recorded_at);initial=_time(reference['last_confirmed_at'])
        except ValueError:return False
        age=(record-confirmed).total_seconds()
        return initial<=confirmed<=record and 0<=age<=self.confirmation_max_age_seconds


def target_matches(target,expected_sha256,recorded_at,*,live_target=None):
    if live_target is None:return sha256_hex(canonical_json(target))==expected_sha256
    if type(live_target) is not SglangReuseALiveTargetIdentity:raise ValueError('SGLANG_LIVE_TARGET_MODE_INVALID')
    return live_target.matches(target,expected_reference_sha256=expected_sha256,recorded_at=recorded_at)


def target_sequence_matches(rows,expected_sha256,*,live_target=None):
    if live_target is None:return all(target_matches(r.get('target'),expected_sha256,r.get('recorded_at')) for r in rows)
    if type(live_target) is not SglangReuseALiveTargetIdentity:raise ValueError('SGLANG_LIVE_TARGET_MODE_INVALID')
    # Runtime freezes the admission snapshot throughout a request.
    if type(rows) is not list or [r.get('phase') for r in rows] not in (['started','final'],['final']):return False
    admission=rows[0]
    if not target_matches(admission.get('target'),expected_sha256,admission.get('recorded_at'),live_target=live_target):return False
    try:
        stamps=[_time(r.get('recorded_at')) for r in rows]
    except ValueError:return False
    return (stamps==sorted(stamps) and all(
        canonical_json(r.get('target'))==canonical_json(admission['target']) for r in rows))


def checked_target_identity(value,expected_sha256):
    if value is not None and (type(value) is not SglangReuseALiveTargetIdentity
            or value.reference_sha256!=expected_sha256):
        raise ValueError('SGLANG_LIVE_TARGET_REFERENCE_UNMATCHED')
    return value


def from_startup_confirmation(reference_json,*,target_confirmation,installation_receipt_sha256,
                              reference_verification_receipt_sha256):
    """Consume Main's independently validated installed configuration reference.

    This verifies the closed input contract, not the source of the receipt. Main
    must verify original installation/configuration bytes before calling it.
    """
    fields={'source','max_age_s','runtime_setting','configuration_sha256'}
    if (type(target_confirmation) is not dict or set(target_confirmation)!=fields
            or target_confirmation['source'] not in ('host_snapshot','kubernetes_api')
            or target_confirmation['runtime_setting']!='collector_stale_after_s'
            or not _hash(target_confirmation['configuration_sha256']) or not _hash(installation_receipt_sha256)):
        raise ValueError('SGLANG_LIVE_TARGET_STARTUP_CONFIRMATION_INVALID')
    receipt=sha256_hex(canonical_json(dict(installation_receipt_sha256=installation_receipt_sha256,
        target_confirmation=target_confirmation)))
    return SglangReuseALiveTargetIdentity(reference_json,target_confirmation['max_age_s'],
        reference_verification_receipt_sha256,receipt)
