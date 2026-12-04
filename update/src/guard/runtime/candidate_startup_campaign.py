"""Single-boot startup trials with an unconditional bounded release attempt."""
from copy import deepcopy
import time
import uuid

from guard.collectors.owned_profiler import collect, verify_sources
from guard.models import canonical_json, sha256_hex


def run(transport, strategy, *, target, sleep=time.sleep):
    if (type(strategy) is not dict or set(strategy) != {'http', 'delay', 'collection'}
            or set(strategy['delay']) != {'inspect', 'release'}
            or set(strategy['collection']) != {'stages', 'admission', 'delay'}):
        raise ValueError('CANDIDATE_STARTUP_STRATEGY_INVALID')
    token, target_sha = uuid.uuid4().hex, sha256_hex(canonical_json(target))
    rows, controls, captures, gaps = [], [], {}, []
    release_attempted, held = False, None
    try:
        # Source/assets/launch identity must be checked before challenge traffic.
        verify_sources(transport, strategy['delay']['inspect'], target=target, target_sha256=target_sha)
        rows.append(transport.perform('before', token))
        inspections = 0
        while transport.base.clock() < transport.base.deadline and inspections < 256:
            inspections += 1
            packet = transport.control(strategy['delay']['inspect'], target=target, target_sha256=target_sha)
            controls.append(packet)
            if packet['projection']['hold'] is not None:
                held = packet['projection']
                break
            sleep(min(0.2, max(0, transport.base.deadline - transport.base.clock())))
        if held is None:
            raise ValueError('CANDIDATE_STARTUP_HOLD_UNOBSERVED')
        if held.get('configured_hold_deadline_elapsed') is True:
            gaps.append('startup_hold_budget_elapsed_at_inspect')
        else:
            rows.append(transport.perform('during', token))
    except Exception:
        gaps.append('startup_trial_or_control_unavailable')
    finally:
        # Even an absent/foreign HOLD or failed trial gets a release attempt.
        # The pinned actuator's independent expiry still resumes native work if
        # ownership/source checks prevent release; expiry is never a success.
        release_attempted = True
        try:
            release = transport.control(strategy['delay']['release'], target=target, target_sha256=target_sha)
            controls.append(release)
            if release['projection'].get('configured_hold_deadline_elapsed') is True:
                gaps.append('startup_hold_budget_elapsed_at_release')
        except Exception:
            gaps.append('startup_release_unverified')
    if len(rows) == 2 or (len(rows) == 1 and 'startup_hold_budget_elapsed_at_inspect' in gaps):
        try:
            while transport.base.clock() < transport.base.deadline:
                state = transport.startup()['engine_readiness']
                if state is not None and state['pod_ready'] is True and state['container_ready'] is True:
                    rows.append(transport.perform('after', token))
                    break
                sleep(min(0.2, max(0, transport.base.deadline - transport.base.clock())))
            if rows[-1]['phase'] != 'after': gaps.append('startup_ready_after_release_unobserved')
        except Exception:
            gaps.append('startup_after_release_trial_unavailable')
    # The delay journal is needed to explain the controlled window and expiry.
    for component in ('delay', 'stages', 'admission'):
        diagnostics = []
        try:
            captures[component] = collect(transport, strategy['collection'][component], target=target,
                                          target_sha256=target_sha, kind='initialization', diagnostics=diagnostics)
        except Exception:
            prefix = 'startup_' + component + '_capture_'
            gaps.append(prefix + 'unavailable')
            gaps.extend(prefix + code.lower() for code in diagnostics)
    return {'schema': 'guard-candidate-startup-campaign/1', 'target_sha256': target_sha,
        'trials': deepcopy(rows), 'controls': deepcopy(controls), 'captures': captures,
        'release_attempted': release_attempted, 'gaps': sorted(set(gaps) | {
            'native_producer_unregistered', 'startup_policy_and_native_trial_correspondence_unverified'}),
        'data_origin': 'EXAMPLE' if transport.process_observation_origin == 'EXAMPLE' else 'DECLARED',
        'actual_service_admission_verified': False, 'runtime_qualified': False, 'gpu_execution': False,
        'whole_check_complete': False, 'is_product_evidence_or_report': False}
