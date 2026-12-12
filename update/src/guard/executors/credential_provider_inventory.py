"""Bind safe API declarations around the existing qualified worker collection."""
from pathlib import Path
from guard.adapters import credential_provider_inventory as inventory
from guard.models import canonical_json,sha256_hex


def snapshot(transport):
    value={'available':False,'declarations':None,'diagnostic_codes':[]}
    try:
        pods=transport._verify(capture_snapshot=True)
        value.update(available=True,declarations=inventory.project(pods['engine'],transport.binding['engine']))
    except Exception:value['diagnostic_codes'].append('CREDENTIAL_PROVIDER_OWNED_SNAPSHOT_UNVERIFIED')
    return value


def finish(ctx,before,after,summary):
    """Never borrow a registered worker producer's whole-provider qualification."""
    result={'schema':'guard-owned-credential-provider-inventory/2','before':before,'after':after,
        'declarations_stable':False,'worker_associations':None,'provider_bindings':None,
        'candidate_paths_match_policy':False,
        'declaration_ancestry_bound':False,'candidate_access_refusal_bound':False,
        'provider_resolution_verified':False,'credential_use_verified':False,
        'provider_authority_verified':False,'whole_inheritance_verified':False,
        'diagnostic_codes':[],
        'provider_scope_verified':False,'gpu_qualified':False,'qualified_registered':False,
        'source_sha256':sha256_hex(Path(inventory.__file__).read_bytes()+Path(__file__).read_bytes())}
    if before['available']and after['available']:
        result['declarations_stable']=before['declarations']==after['declarations']
        if not result['declarations_stable']:result['diagnostic_codes'].append('CREDENTIAL_PROVIDER_DECLARATIONS_CHANGED')
    elif not before['available']:return result
    worker=summary.get('worker_security_probe')or{}
    scope=summary.get('worker_security_scope')or{}
    process=summary['process_observation'];packet=process.get('packet')or{}
    source=packet.get('capture_subject')or{}
    try:
        from guard.collectors.worker_security import load_prepared
        prepared,cfg=load_prepared(ctx._worker_security_prepared)
        if(worker.get('available')is not True or worker.get('qualified_registered')is not True
                or worker.get('target_sha256')!=sha256_hex(canonical_json(ctx.target))
                or worker.get('prepared_sha256')!=sha256_hex(canonical_json(prepared))):raise ValueError
        records=[]
        for record in worker['records']:
            subject=record['context']
            matches=[p for p in packet.get('processes',[])if p['pid_identity_stable']is True
                and p['pid']==subject['pid']and p['start_ticks']==subject['start_ticks']
                and p['uid_effective']==subject['uid_effective']and p['cap_eff']==subject['cap_eff']
                and p['mount_namespace_inode']==subject['mount_namespace_inode']
                and source.get('pid_namespace_inode')==subject['pid_namespace_inode']]
            if len(matches)==1:records.append(record)
        complete=(scope.get('selected_tp_worker_roster_verified')is True
            and sorted(r['rank']for r in records)==cfg['expected_ranks']
            and process.get('binding_verified_before_after')is True
            and result['declarations_stable']and before['declarations']['declarations_complete'])
        result['worker_associations']=inventory.associate(before['declarations'],records,roster_complete=complete)
        try:
            # The Pod generation is the one carried by the same process
            # snapshot; worker records are already joined to its current PIDs.
            prior=process.get('binding_before')or{};current=process.get('binding_after')or{}
            generation=(prior.get('pod_uid')==current.get('pod_uid')==before['declarations'].get('pod_uid'))
            binding=inventory.bind(before['declarations'],records,roster_complete=complete,
                same_pod_generation=generation)
            result['provider_bindings']=binding
            # A stale or differently prepared worker probe cannot stand in for
            # the policy's current candidate paths.
            try:
                policy_paths=(summary.get('fixture')or{}).get('candidate_paths')
                probe_paths=[candidate['path']for candidate in binding['candidates']]
                paths_match=type(policy_paths)is list and sorted(policy_paths)==probe_paths
            except(TypeError,KeyError,AttributeError):paths_match=False
            result['candidate_paths_match_policy']=paths_match
            result['declaration_ancestry_bound']=binding['declaration_ancestry_bound']and paths_match
            result['candidate_access_refusal_bound']=binding['candidate_outcomes_bound']and paths_match
            for code in binding['diagnostic_codes']:
                if code not in result['diagnostic_codes']:result['diagnostic_codes'].append(code)
            if not paths_match and 'CREDENTIAL_PROVIDER_PROBE_PATHS_DIFFER_FROM_POLICY' not in result['diagnostic_codes']:
                result['diagnostic_codes'].append('CREDENTIAL_PROVIDER_PROBE_PATHS_DIFFER_FROM_POLICY')
        except Exception:result['diagnostic_codes'].append('CREDENTIAL_PROVIDER_BINDING_UNVERIFIED')
    except Exception:result['diagnostic_codes'].append('CREDENTIAL_PROVIDER_WORKER_ASSOCIATION_UNVERIFIED')
    return result
