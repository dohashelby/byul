"""Re-read C auth originals on the exact sealed original RPT/EVD/RES graph.

Explicit SGLang supplemental review only. Never edits objects, rewrites a
verdict, substitutes a dependency RES, or claims original full-check coverage.
"""
from guard.models import Kind,sha256_hex,canonical_json
from guard.runtime.bounded import strict_json
from guard.store.integrity import verify_attachment
from .trial_scope import _scope
from .field_originals import original_functional_verdict,report_side_projection
from .role_probe import join_role_gateway_auth
from .gateway_auth_collection import project_gateway_packet

NAMES={'sglang-role-response-receipts.json','sglang-gateway-auth-capture.json','sglang-gateway-auth-original.jsonl',
    'sglang-gateway-auth-preparation.json','sglang-role-gateway-auth-join.json'}


def _original(store,evidence,name,cap):
    matches=[a for a in evidence.artifacts if a.name==name]
    if len(matches)!=1:raise ValueError('C_ROLE_REPORT_ORIGINAL_NOT_UNIQUE')
    artifact=matches[0];verify_attachment(store.root,artifact)
    with (store.root/artifact.path).open('rb') as stream:raw=stream.read(cap+1)
    if not 0<len(raw)<=cap or len(raw)!=artifact.bytes or sha256_hex(raw)!=artifact.sha256:raise ValueError('C_ROLE_REPORT_ORIGINAL_CHANGED')
    return raw


def review_role_report(store,ref):
    if ref.kind!=Kind.RPT:raise ValueError('C_ROLE_REPORT_RPT_REQUIRED')
    report=store.resolve(ref);store.validate_object(report)
    plans=[r for r in report.inputs_manifest if r.kind==Kind.PLAN]
    if len(plans)!=1:raise ValueError('C_ROLE_REPORT_PLAN_NOT_UNIQUE')
    plan=store.resolve(plans[0]);policy=store.resolve(plan.inputs.policy)
    evds={};results={}
    for item in report.inputs_manifest:
        if item.kind not in (Kind.EVD,Kind.RES):continue
        obj=store.resolve(item)
        if obj.check_id!='REQ-03':continue
        slot=obj.side
        target=evds if item.kind==Kind.EVD else results
        if slot in target:raise ValueError('C_ROLE_REPORT_SIDE_AMBIGUOUS')
        target[slot]=obj
    rows=[]
    for side,evidence in evds.items():
        result=results.get(side)
        if (evidence.plan!=plan.ref() or evidence.environment not in plan.inputs.environments or evidence.execution.attempt_id!=report.execution_attempt_id
                or result is None or result.evidence!=evidence.ref() or result.side!=side or result.as_of!=report.as_of):
            raise ValueError('C_ROLE_REPORT_RESULT_EVIDENCE_MISMATCH')
        row=next((r for r in report.by_check if r.check_id=='REQ-03'),None)
        shown=getattr(row,side.value,None) if row is not None else None
        if shown is None or shown!=report_side_projection(report,result,evidence):
            raise ValueError('C_ROLE_REPORT_PROJECTION_MISMATCH')
        env=store.resolve(evidence.environment);_scope(env);store.validate_object(evidence)
        current={'side':side.value,'environment_ref':env.ref().model_dump(mode='json'),'engine_version':env.engine.version,
            'evidence_ref':evidence.ref().model_dump(mode='json'),'result_ref':result.ref().model_dump(mode='json'),
            'original_security_verdict':result.verdicts.security.value,'original_functional_verdict':original_functional_verdict(result),
            'original_security_failure_tags':[v.value for v in result.security_failure_tags],
            'source_chain_verified':False,'whole_check_verified':False,'producer_authenticated':False}
        present=[a.name for a in evidence.artifacts if a.name in NAMES]
        if len(present)!=len(set(present)):raise ValueError('C_ROLE_REPORT_ORIGINAL_NOT_UNIQUE')
        missing=sorted(NAMES-set(present))
        if missing:
            from .native_handler_verdict import FIELD as NATIVE_FIELD
            from .role_authorization import FIELDS as AUTH_FIELDS
            from .management_read_verdict import FIELDS as READ_FIELDS
            # Missing base originals must not bypass the optional strict
            # consumers below. A declared True/collected flag is no source.
            for fields,reason in [({NATIVE_FIELD},'C_ROLE_REPORT_NATIVE_ORIGINALS_INCOMPLETE'),
                    (set(AUTH_FIELDS),'C_ROLE_REPORT_AUTHORIZATION_ORIGINALS_INCOMPLETE'),
                    (set(READ_FIELDS),'C_ROLE_REPORT_READ_EFFECT_ORIGINALS_INCOMPLETE')]:
                if any(key in evidence.observations and evidence.observations[key].collected for key in fields):raise ValueError(reason)
            rows.append({**current,'state':'SOURCE_ORIGINALS_NOT_COLLECTED','missing_artifacts':missing});continue
        if report.execution_attempt_id is None or evidence.execution.attempt_id!=report.execution_attempt_id:
            raise ValueError('C_ROLE_REPORT_ATTEMPT_NOT_BOUND')
        originals={name:_original(store,evidence,name,8*1024**2 if name=='sglang-gateway-auth-capture.json' else 2*1024**2) for name in NAMES}
        prepared=strict_json(originals['sglang-gateway-auth-preparation.json'],limit=65536);s=prepared['scope']
        # Explicit hash domain: SHA256(UTF-8 existing execution.attempt_id).
        if (s['plan_sha256']!=plan.content_sha256 or s['environment_sha256']!=env.content_sha256
                or s['policy_sha256']!=policy.content_sha256 or s['attempt_sha256']!=sha256_hex(report.execution_attempt_id.encode())):
            raise ValueError('C_ROLE_REPORT_SCOPE_NOT_BOUND')
        packet=strict_json(originals['sglang-gateway-auth-capture.json'],limit=8*1024**2)
        protected,raws=project_gateway_packet(packet,prepared,env=env,policy=policy)
        if len(raws)!=1 or next(iter(raws.values()))!=originals['sglang-gateway-auth-original.jsonl']:
            raise ValueError('C_ROLE_REPORT_CAPTURE_ORIGINAL_MISMATCH')
        joined=join_role_gateway_auth(originals['sglang-role-response-receipts.json'],originals['sglang-gateway-auth-original.jsonl'],prepared,env=env,policy=policy)
        saved=strict_json(originals['sglang-role-gateway-auth-join.json'],limit=2*1024**2)
        if type(saved) is not dict or saved.get('schema')!='guard-sglang-role-gateway-auth-join/2':raise ValueError('C_ROLE_REPORT_JOIN_VERSION_UNREVIEWED')
        if saved!=joined:raise ValueError('C_ROLE_REPORT_JOIN_PROJECTION_CHANGED')
        complete=bool(protected['all_current_process_contexts_verified'] and protected['all_source_recordings_complete']
            and joined['all_captured_pairs_correlated'] and joined['all_approved_subject_inputs_matched'])
        from .role_authorization import FIELDS,ARTIFACT,project_authorization
        qualification={}
        from .gateway_auth_arrival import ARTIFACT as ARRIVALS,review_gateway_arrivals
        if any(a.name==ARRIVALS for a in evidence.artifacts):
            arrival_raw=_original(store,evidence,ARRIVALS,2*1024**2)
            saved_arrivals=strict_json(arrival_raw,limit=2*1024**2)
            if type(saved_arrivals) is not dict:raise ValueError('C_ROLE_REPORT_ARRIVAL_REQUIRED')
            recomputed_arrivals=review_gateway_arrivals(originals['sglang-gateway-auth-capture.json'],prepared,
                env=env,policy=policy,event_keys=saved_arrivals.get('selection'))
            if saved_arrivals!=recomputed_arrivals:raise ValueError('C_ROLE_REPORT_ARRIVAL_PROJECTION_CHANGED')
            qualification.update(independent_read_arrivals_recomputed=True,independent_read_arrivals=recomputed_arrivals)
        if set(FIELDS)&set(evidence.observations):
            if not set(FIELDS)<=set(evidence.observations):raise ValueError('C_ROLE_REPORT_AUTHORIZATION_PARTIAL')
            original=_original(store,evidence,ARTIFACT,65536)
            document=strict_json(originals['sglang-role-response-receipts.json'],limit=2*1024**2)
            expected=project_authorization(joined,protected,receipts_complete=document['all_actual_response_ids_captured'])
            if strict_json(original,limit=65536)!=expected:raise ValueError('C_ROLE_REPORT_AUTHORIZATION_PROJECTION_CHANGED')
            for key,value in expected['observations'].items():
                actual=evidence.observations[key]
                if actual.value!=value['value'] or actual.collected!=value['collected']:
                    raise ValueError('C_ROLE_REPORT_AUTHORIZATION_OBSERVATION_CHANGED')
            qualification.update({'authorization_observations_recomputed':True,
                'authorization_original_sha256':sha256_hex(original),'source_qualifiers':expected['observations']}
            )
        from .gateway_read_effects import ARTIFACT as READ_JOIN,project_read_effect_packet,join_read_effects
        effect_names={READ_JOIN,'sglang-gateway-read-effects-capture.json','sglang-gateway-read-effects-original.jsonl',
            'sglang-gateway-read-effects-preparation.json','sglang-management-read-controls.json'}
        effect_present={a.name for a in evidence.artifacts}&effect_names
        if effect_present:
            if effect_present!=effect_names:raise ValueError('C_ROLE_REPORT_READ_EFFECT_ORIGINALS_INCOMPLETE')
            eoriginals={name:_original(store,evidence,name,8*1024**2 if name.endswith('capture.json') else 2*1024**2) for name in effect_names}
            ep=strict_json(eoriginals['sglang-gateway-read-effects-preparation.json'],limit=65536)
            ec=strict_json(eoriginals['sglang-gateway-read-effects-capture.json'],limit=8*1024**2)
            _,eraws=project_read_effect_packet(ec,ep,prepared,env=env,policy=policy)
            if len(eraws)!=1 or next(iter(eraws.values()))!=eoriginals['sglang-gateway-read-effects-original.jsonl']:
                raise ValueError('C_ROLE_REPORT_READ_EFFECT_CAPTURE_CHANGED')
            control=strict_json(eoriginals['sglang-management-read-controls.json'],limit=65536)
            recomputed=join_read_effects(originals['sglang-role-response-receipts.json'],originals['sglang-gateway-auth-original.jsonl'],
                packet,ec,ep,prepared,env=env,policy=policy,selected_logical_ids=control['selected_logical_ids'])
            if strict_json(eoriginals[READ_JOIN],limit=2*1024**2)!=recomputed:raise ValueError('C_ROLE_REPORT_READ_EFFECT_JOIN_CHANGED')
            qualification.update(management_read_effects_recomputed=True,management_read_effects=recomputed)
            from .management_read_verdict import FIELDS as READ_FIELDS,project_read_observations
            if set(READ_FIELDS)&set(evidence.observations):
                if not set(READ_FIELDS)<=set(evidence.observations):raise ValueError('C_ROLE_REPORT_READ_VERDICT_PARTIAL')
                expected=project_read_observations(recomputed,control['paths'],policy.values.get('REQ-03'))
                for key,value in expected.items():
                    actual=evidence.observations[key]
                    if actual.value!=value['value'] or actual.collected!=value['collected']:raise ValueError('C_ROLE_REPORT_READ_VERDICT_OBSERVATION_CHANGED')
                qualification['management_read_verdict_observations_recomputed']=True
        from .native_handler_role import NAMES as NATIVE_NAMES,LIVE_NAMES,ARTIFACT as NATIVE_JOIN,review_bundle
        from .native_handler_verdict import FIELD as NATIVE_FIELD,project_observation
        native_names=set(NATIVE_NAMES.values())|{NATIVE_JOIN}
        native_present={a.name for a in evidence.artifacts}&native_names
        live_present={a.name for a in evidence.artifacts}&set(LIVE_NAMES.values())
        if live_present:
            if live_present!=set(LIVE_NAMES.values()):raise ValueError('C_ROLE_REPORT_NATIVE_LIVE_ORIGINALS_INCOMPLETE')
            NATIVE_NAMES={**NATIVE_NAMES,**LIVE_NAMES};native_names=set(NATIVE_NAMES.values())|{NATIVE_JOIN}
            native_present={a.name for a in evidence.artifacts}&native_names
        if native_present:
            if native_present!=native_names:raise ValueError('C_ROLE_REPORT_NATIVE_ORIGINALS_INCOMPLETE')
            nb={k:_original(store,evidence,n,8*1024**2) for k,n in NATIVE_NAMES.items()}
            saved=strict_json(_original(store,evidence,NATIVE_JOIN,2*1024**2),limit=2*1024**2)
            if type(saved) is not dict:raise ValueError('C_ROLE_REPORT_NATIVE_JOIN_REQUIRED')
            expected=review_bundle(nb,role_client_raw=originals['sglang-role-response-receipts.json'],
                gateway_raw=originals['sglang-gateway-auth-original.jsonl'],gateway_prepared=prepared,gateway_packet=packet,
                env=env,policy=policy,logical_id_sha256=saved.get('logical_id_sha256'))
            if saved!=expected:raise ValueError('C_ROLE_REPORT_NATIVE_PROJECTION_CHANGED')
            if NATIVE_FIELD in evidence.observations:
                from guard.store.packs import get_pack
                from .native_handler_verdict import selected as native_selected,META as NATIVE_META
                selected_check=get_pack(store,plan.inputs.pack).checks['REQ-03']
                if (not native_selected(selected_check) or getattr(selected_check,NATIVE_META)['logical_id_sha256']!=expected['logical_id_sha256']):
                    raise ValueError('C_ROLE_REPORT_NATIVE_SELECTED_REQUEST_CHANGED')
                from .native_handler_verdict import normal_input
                role=normal_input(selected_check,expected['logical_id_sha256'])['as_role']
                actual=evidence.observations[NATIVE_FIELD];value=project_observation(expected,expected_subject_label=role)[NATIVE_FIELD]
                if actual.value!=value['value'] or actual.collected!=value['collected']:raise ValueError('C_ROLE_REPORT_NATIVE_OBSERVATION_CHANGED')
            qualification.update(normal_native_handler_recomputed=True,normal_native_handler=expected)
        elif NATIVE_FIELD in evidence.observations and evidence.observations[NATIVE_FIELD].collected:
            raise ValueError('C_ROLE_REPORT_NATIVE_ORIGINALS_INCOMPLETE')
        rows.append({**current,'state':'SOURCE_CHAIN_VERIFIED_LIMITED' if complete else 'SOURCE_CHAIN_INCOMPLETE',
            'source_chain_verified':complete,'scope_sha256':prepared['scope_sha256'],'originals_sha256':{k:sha256_hex(v) for k,v in originals.items()},
            'joined':joined,'original_route_and_handler_effect_requirements_still_apply':True,**qualification})
    if set(results)!=set(evds):raise ValueError('C_ROLE_REPORT_RESULT_EVIDENCE_MISMATCH')
    return {'schema':'guard-sglang-role-report-supplement/1','source_report':ref.model_dump(mode='json'),
        'source_plan':plan.ref().model_dump(mode='json'),'execution_attempt_id':report.execution_attempt_id,
        'rows':rows,'official_report':False,'original_verdicts_unchanged':True,'whole_check_verified':False}


def recipe_files():
    from pathlib import Path
    from guard.core import report
    from . import field_originals, field_scope
    from .role_probe_execution import observed_role_route_recipe_files
    return observed_role_route_recipe_files() | {Path(__file__), Path(report.__file__),
        Path(field_originals.__file__), Path(field_scope.__file__)}
