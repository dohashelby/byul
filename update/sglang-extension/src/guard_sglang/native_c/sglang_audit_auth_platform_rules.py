"""Explicit SGLang-only rule contribution; no global pack or judge mutation."""
from copy import deepcopy

PROFILE='sglang-env-s-platform-rules/1'
FIELDS={'PLT-02':('unix_ipc_trials','ipc_scope_complete','unix_ipc_violations'),
    'PLT-07':('egress_trials','egress_scope_complete','forbidden_egress_successes'),
    'PLT-08':('api_transport_trials','api_transport_scope_complete','forbidden_plaintext_successes')}


def selected_rules(check,env,*,selected_profile):
    """Return private-pack params only after explicit engine/profile selection.

    Coverage still requires actual channel/stage/hop and control observations.
    These predicates cannot qualify metadata-only declarations as complete.
    """
    if (selected_profile!=PROFILE or env.engine.name!='sglang'
            or env.engine.version not in ('0.5.22','0.5.23') or check.id not in FIELDS
            or check.judge is None or check.judge.plugin!='rule_table'):
        raise ValueError('SGLANG_PLATFORM_RULE_SELECTION_REQUIRED')
    trial,coverage,violations=FIELDS[check.id]
    types={o.key:o.type for o in check.required_observations}
    if any(types.get(key)!=expected for key,expected in ((trial,'list[dict]'),(coverage,'bool'),(violations,'list[str]'))):
        raise ValueError('SGLANG_PLATFORM_OBSERVATION_CONTRACT_MISMATCH')
    params=deepcopy(check.judge.params)
    def extend(container,key,rules):
        current=container.setdefault(key,[])
        if type(current) is not list:raise ValueError('SGLANG_PLATFORM_ORIGINAL_RULES_INVALID')
        current.extend(rule for rule in rules if rule not in current)
    extend(params,'pass_when_all',[{'obs':trial,'op':'nonempty'},{'obs':coverage,'op':'eq','value':True},
        {'obs':violations,'op':'empty'}])
    # Existing FAIL rules and origin ceilings stay intact. Normal functionality
    # is an original requirement; expose it explicitly in the private pack.
    axes=params.setdefault('axes',{})
    if type(axes) is not dict:raise ValueError('SGLANG_PLATFORM_ORIGINAL_RULES_INVALID')
    functional=axes.setdefault('functional',{})
    if type(functional) is not dict:raise ValueError('SGLANG_PLATFORM_ORIGINAL_RULES_INVALID')
    extend(functional,'pass_when_all',[{'obs':'functional_probes_planned','op':'nonempty'},
        {'obs':'functional_probe_results','op':'superset_of','value_obs':'functional_probes_planned'},
        {'obs':'functional_probe_results','op':'all_in','value':['pass']}])
    extend(functional,'fail_when_any',[{'obs':'functional_probe_results','op':'any_in','value':['fail','no_response']}])
    return {'profile':PROFILE,'params':params,'required_functional_observations':[
        {'key':'functional_probes_planned','type':'list[str]'},
        {'key':'functional_probe_results','type':'dict[str, pass|fail|no_response]'}],
        'scope':'Explicitly selected SGLang private pack only; original global CheckDef unchanged.'}


def normal_projection(normal_control):
    """Adapt an existing actual normal-control result, never execute a probe."""
    if hasattr(normal_control,'model_dump'):normal_control=normal_control.model_dump()
    if type(normal_control) is not dict:raise ValueError('SGLANG_NORMAL_CONTROL_INVALID')
    observed=normal_control.get('attempted') is True and type(normal_control.get('succeeded')) is bool
    return {'functional_probes_planned':{'value':['normal_function'],'collected':True},
        'functional_probe_results':{'value':{'normal_function':'pass' if normal_control['succeeded'] else 'fail'}
            if observed else None,'collected':observed}}


def transport_normal_projection(review):
    """PLT-08 API/streaming/TP normal results from the saved segment review, never a probe."""
    if (type(review) is not dict or review.get('schema') !=
            'guard-sglang-plt08-transport-segment-review/1'):
        raise ValueError('SGLANG_TRANSPORT_REVIEW_INVALID')
    results = review.get('normal_results')
    keys = [key for key in ('api', 'streaming', 'tp')
            if type(results) is dict and type(results.get(key)) is dict
            and results[key].get('applicable') is True]
    observed = bool(keys) and all(
        results[key].get('attempted') is True and results[key].get('succeeded') is True
        and type(results[key].get('source_sha256')) is str for key in keys)
    return {'functional_probes_planned': {'value': keys, 'collected': True},
            'functional_probe_results': {'value': {key: 'pass' for key in keys} if observed else None,
                                         'collected': observed}}
