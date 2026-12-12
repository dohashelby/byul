"""Reuse exact process snapshot and pidfd readers for selected descendants.

This is a gate for an existing separately approved Main control, not a stop
implementation or authority. Explicit selection never proves all workers or
resource/device cleanup. Original recipes, readers and permissions are intact.
"""
from copy import deepcopy
import threading
from guard.models import canonical_json,sha256_hex
from . import process_tree,armed_exit,process_observation as process

SCOPE=('environment_sha256','target_sha256','binding_sha256','attempt_sha256')


def _prepare(tree_bundle,selected_contexts,receipt,timeout_ms,arm_validity_ms,nonces=None):
    if (type(tree_bundle) is not dict or set(tree_bundle)!={'config','envelope'}
            or type(receipt) is not dict
            or type(selected_contexts) is not list or not 1<=len(selected_contexts)<=64
            or any(not process._context(c) for c in selected_contexts)
            or len({canonical_json(c) for c in selected_contexts})!=len(selected_contexts)):
        raise ValueError('SGLANG_WORKER_EXIT_SELECTION_UNVERIFIED')
    tree=process_tree.project_process_tree(tree_bundle['envelope'],config=tree_bundle['config'])
    if receipt.get('version')!=tree['version']:raise ValueError('SGLANG_WORKER_EXIT_VERSION_UNVERIFIED')
    rows=[]
    for index,context in enumerate(selected_contexts):
        matches=[r for r in tree['observed_descendants'] if r['identity']['source_process_context']==context
            and r['eligible_same_parent_snapshot_fact']]
        if len(matches)!=1:raise ValueError('SGLANG_WORKER_EXIT_SNAPSHOT_UNVERIFIED')
        identity=matches[0]['identity']
        config=armed_exit.prepare_armed_exit_collection(identity,receipt,
            **{k:tree[k] for k in SCOPE},timeout_ms=timeout_ms,arm_validity_ms=arm_validity_ms,
            nonce=nonces[index] if nonces is not None else None)
        recipe=armed_exit.armed_exit_contract(config,receipt)
        rows.append({'context':deepcopy(context),'snapshot_finished_ns':identity['observed_finished_ns'],
            'config':config,'source_sha256':recipe['source_sha256'],'stdin_sha256':recipe['stdin_sha256']})
    return {'schema':'guard-sglang-worker-exit-cohort/1','version':tree['version'],**{k:tree[k] for k in SCOPE},
        'data_origin':tree['data_origin'],'tree_config_sha256':sha256_hex(canonical_json(tree_bundle['config'])),
        'tree_envelope_sha256':sha256_hex(canonical_json(tree_bundle['envelope'])),'rows':rows,
        'snapshot_missing':tree['missing'],'entire_worker_inventory_verified':False,
        'execution_authorized':False,'resource_reclamation_verified':False,'whole_scope_complete':False}


def prepare_worker_exit_cohort(tree_bundle,selected_contexts,receipt,*,timeout_ms,arm_validity_ms):
    """Explicitly selected same-parent snapshot identities, no role inference."""
    return _prepare(tree_bundle,selected_contexts,receipt,timeout_ms,arm_validity_ms)


def _validate(cohort,tree_bundle,receipt):
    try:
        if type(cohort) is not dict or type(cohort.get('rows')) is not list or not 1<=len(cohort['rows'])<=64:raise ValueError
        rows=cohort['rows'];configs=[r['config'] for r in rows]
        timeout=configs[0]['watch']['timeout_ms'];validity=configs[0]['arm_validity_ms']
        expected=_prepare(tree_bundle,[r['context'] for r in rows],receipt,timeout,validity,[c['nonce'] for c in configs])
        if cohort!=expected:raise ValueError
    except (KeyError,IndexError,TypeError,ValueError):raise ValueError('SGLANG_WORKER_EXIT_COHORT_UNVERIFIED') from None


class WorkerExitCohortGate:
    """All selected streams must be freshly armed before ONE approved control.

    Main holds this instance under its attempt lock. No cross-instance replay
    protection, new signals, retries, process waiting or policy is supplied.
    """
    def __init__(self,cohort,tree_bundle,receipt):
        _validate(cohort,tree_bundle,receipt)
        self._cohort=deepcopy(cohort);self._receipt=deepcopy(receipt);self._lock=threading.Lock();self._used=False

    def invoke(self,fresh_preconditions,approved_control):
        if not callable(fresh_preconditions) or not callable(approved_control):raise ValueError('SGLANG_WORKER_EXIT_CALLBACK_REQUIRED')
        with self._lock:
            if self._used:raise ValueError('SGLANG_WORKER_EXIT_GATE_ALREADY_CONSUMED')
            value=fresh_preconditions()
            if (type(value) is not dict or set(value)!={'arms','checked_at_ns','binding_now_sha256'}
                    or type(value['arms']) is not list or len(value['arms'])!=len(self._cohort['rows'])
                    or not process._integer(value['checked_at_ns'])
                    or value['binding_now_sha256']!=self._cohort['binding_sha256']):
                raise ValueError('SGLANG_WORKER_EXIT_FRESH_COHORT_UNVERIFIED')
            checked=[];nonces=set()
            for row,envelope in zip(self._cohort['rows'],value['arms']):
                config=row['config']
                result=armed_exit.check_arm_preconditions(envelope,config=config,receipt=self._receipt)
                arm=armed_exit._arm(envelope['arm_raw'],config)
                # First checked ARM must still be valid at the independently
                # reported common current time, after the last actor/reader check.
                if (not row['snapshot_finished_ns']<=arm['first_check_started_ns']
                        or not result['checked_at_ns']<=value['checked_at_ns']<arm['expires_ns']
                        or result['nonce'] in nonces):
                    raise ValueError('SGLANG_WORKER_EXIT_COHORT_CLOCK_UNVERIFIED')
                nonces.add(result['nonce']);checked.append(result)
            self._used=True
            approved_control() # Return/exception semantics and approval remain Main's.
            return {'schema':'guard-sglang-worker-exit-cohort-arm-review/1','selected_streams_checked':checked,
                'checked_at_ns':value['checked_at_ns'],'selected_snapshot_sha256':self._cohort['tree_envelope_sha256'],
                'execution_authorized':False,'entire_worker_inventory_verified':False,'whole_scope_complete':False}


def review_worker_exit_cohort(cohort,tree_bundle,receipt,envelopes):
    """Per-selected-worker original facts; absent/invalid peers stay explicit.

    Output bundles can be passed unchanged to normal_episode's existing
    termination_bundles input alongside the same process_tree_bundle. Existing
    source-role, archive/EVD/RES/report gates are not replaced by this review.
    """
    _validate(cohort,tree_bundle,receipt)
    if type(envelopes) is not list or len(envelopes)!=len(cohort['rows']):
        raise ValueError('SGLANG_WORKER_EXIT_RESULT_BOUND')
    facts=[];bundles=[];missing=['selected_snapshot_has_gaps'] if cohort['snapshot_missing'] else []
    for index,(row,envelope) in enumerate(zip(cohort['rows'],envelopes)):
        fact={'context':deepcopy(row['context']),'retained_collection':None,
            'same_snapshot_then_independent_kernel_exit_observed':False}
        if envelope is None:missing.append('worker_exit_'+str(index)+'_original_unavailable')
        else:
            # Invalid source/wire is a clean rejection of that original, never
            # an excuse to discard another independently verified peer.
            try:
                if envelope.get('data_origin')!=cohort['data_origin']:raise ValueError
                review=armed_exit.project_armed_exit(envelope,config=row['config'],receipt=receipt)
                interval=review['facts']['exit_between_monotonic_ns']
                ordered=bool(review['facts']['independent_pidfd_exit_observed'] and interval
                    and row['snapshot_finished_ns']<=interval[0])
                fact.update(retained_collection=review,same_snapshot_then_independent_kernel_exit_observed=ordered)
                # A supported result with no ARM is a useful missing-evidence
                # original, but the legacy term archive requires ARM bytes.
                # Keep the full envelope in the optional cohort archive,
                # never manufacture a nonempty ARM or weaken that old limit.
                if type(envelope.get('arm_raw')) is bytes and envelope['arm_raw']:
                    bundles.append({'config':deepcopy(row['config']),'receipt':deepcopy(receipt),'envelope':deepcopy(envelope)})
                if not ordered:missing.append('worker_exit_'+str(index)+'_independent_exit_unverified')
                if review['missing']:missing.append('worker_exit_'+str(index)+'_retained_collection_has_gaps')
            except (KeyError,TypeError,ValueError,AttributeError):missing.append('worker_exit_'+str(index)+'_original_rejected')
        facts.append(fact)
    return {'schema':'guard-sglang-worker-exit-cohort-review/1','version':cohort['version'],
        **{k:cohort[k] for k in SCOPE},'data_origin':cohort['data_origin'],'facts':facts,'termination_bundles':bundles,
        'original_snapshot_missing':deepcopy(cohort['snapshot_missing']),
        'selected_snapshot_sha256':cohort['tree_envelope_sha256'],'selected_exits_all_observed':all(
            f['same_snapshot_then_independent_kernel_exit_observed'] for f in facts),'missing':missing,
        'entire_worker_inventory_verified':False,'source_role_or_error_cause_verified':False,
        'resource_reclamation_verified':False,'device_completion_verified':False,
        'all_input_originals_must_be_retained_by_transport':True,'whole_scope_complete':False}
