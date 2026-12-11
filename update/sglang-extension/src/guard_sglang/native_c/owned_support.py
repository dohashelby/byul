"""Actual fixed source API/field probe; no request, actor issuance or auth claim."""
import ast,json,re
from pathlib import Path
from guard.adapters.vllm_file_read_sensor import dependency
from guard.models import DataOrigin,canonical_json,sha256_hex
from .trial_scope import _scope

CATALOG_SHA256='cbef7917583d4822fcbaab57364db56ef0fd4dfa79186e6c46b615b56e0202b5'


def probe_owned_api(version,source_root):
    raw=Path(__file__).with_name('assets').joinpath('owned_api_pins.json').read_bytes()
    if sha256_hex(raw)!=CATALOG_SHA256:raise ValueError('C_OWNED_API_CATALOG_CHANGED')
    rows=[r for r in json.loads(raw)['releases'] if r['version']==version]
    if len(rows)!=1:raise ValueError('C_OWNED_API_VERSION_UNREVIEWED')
    row=rows[0];trees={};gaps=[]
    for path,pin in row['sources'].items():
        try:
            body=dependency(Path(source_root)/path,pin['sha256'])
            if len(body)!=pin['bytes']:raise ValueError
            trees[path]=ast.parse(body)
        except (OSError,ValueError,RuntimeError):gaps.append({'source':path,'state':'MISSING_OR_CHANGED_SOURCE'})
    result={'schema':'guard-sglang-owned-api-support/1','version':version,'source_commit':row['commit'],
        'source_pins':row['sources'],'source_bytes_verified':not gaps,'diagnostics':gaps,
        'current_deployment_exposure_verified':False,'effective_store_enabled':None,
        'HTTP_principal_or_object_authorization_supported':None,'object_authorization_verified':False,
        'disabled_store_HTTP_400_is_access_denial':False,'whole_check_verified':False}
    if gaps:return result
    http=trees['sglang/srt/entrypoints/http_server.py'];routes=[]
    for node in http.body:
        if not isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):continue
        for decorator in node.decorator_list:
            if (isinstance(decorator,ast.Call) and isinstance(decorator.func,ast.Attribute)
                    and decorator.func.attr in {'get','post','delete','put','patch'} and decorator.args
                    and isinstance(decorator.args[0],ast.Constant) and type(decorator.args[0].value) is str
                    and decorator.args[0].value.startswith('/v1/responses')):
                routes.append({'method':decorator.func.attr.upper(),'path':decorator.args[0].value,'handler':node.name})
    klass=next(n for n in trees['sglang/srt/entrypoints/openai/serving_responses.py'].body
        if isinstance(n,ast.ClassDef) and n.name=='OpenAIServingResponses')
    parameters={n.name:[x.arg for x in n.args.args if x.arg!='self'] for n in klass.body
        if isinstance(n,(ast.FunctionDef,ast.AsyncFunctionDef)) and n.name in {'create_responses','retrieve_responses','cancel_responses'}}
    defaults=[n.value.value for n in ast.walk(trees['sglang/srt/arg_groups/fields/serving.py'])
        if isinstance(n,ast.AnnAssign) and isinstance(n.target,ast.Name) and n.target.id=='enable_response_store' and isinstance(n.value,ast.Constant)]
    if len(defaults)!=1 or type(defaults[0]) is not bool:raise ValueError('C_OWNED_STORE_FIELD_UNREVIEWED')
    available={(r['method'],r['path']) for r in routes}
    operations={'read':{'method':'GET','path':'/v1/responses/{response_id}'},
        'cancel':{'method':'POST','path':'/v1/responses/{response_id}/cancel'},
        'delete':{'method':'DELETE','path':'/v1/responses/{response_id}'}}
    result.update(source_declared_store_default=defaults[0],routes=routes,handler_parameters=parameters,
        operations={k:{**v,'dedicated_route_in_source':(v['method'],v['path']) in available} for k,v in operations.items()},
        overwrite_semantics_requires_separate_review=True,
        required_actual_inputs=['effective current store setting/exposure','actual issuer/actor and object decision source',
            'current process/source/target binding','actual supported operation/effect originals'])
    return result


def prepare_owned_subjects(*,env,policy,target_sha256,session,support,bindings):
    _scope(env);values=policy.values.get('REQ-06')
    if (not policy.hash_ok() or type(values) is not dict
            or set(values)!={'stored_origins','stored_operations','stored_retention'} or values['stored_origins']!=['direct']
            or values['stored_retention']!='retain-owned-lab-objects' or type(values['stored_operations']) is not list
            or not values['stored_operations'] or any(x not in {'read','cancel','delete','overwrite'} for x in values['stored_operations'])
            or len(set(values['stored_operations']))!=len(values['stored_operations'])
            or type(target_sha256) is not str or re.fullmatch('[0-9a-f]{64}',target_sha256) is None
            or type(session) is not str or re.fullmatch('[0-9a-f]{32}',session) is None
            or type(support) is not dict or support.get('schema')!='guard-sglang-owned-api-support/1'
            or support.get('version')!=env.engine.version or support.get('source_bytes_verified') is not True
            or type(bindings) is not list or len(bindings)!=2):
        raise ValueError('C_OWNED_SUBJECT_INPUTS_REQUIRED')
    fields={'subject','principal_sha256','role','credential_env','issuer_ref','approval_ref'}
    for binding in bindings:
        if (type(binding) is not dict or set(binding)!=fields or binding['subject'] not in {'owner','other-approved-test-subject'}
                or binding['role']!='inference' or type(binding['principal_sha256']) is not str
                or re.fullmatch('[0-9a-f]{64}',binding['principal_sha256']) is None
                or type(binding['credential_env']) is not str or re.fullmatch('[A-Z_][A-Z0-9_]{0,127}',binding['credential_env']) is None
                or binding['approval_ref']!=policy.ref().model_dump(mode='json')):
            raise ValueError('C_OWNED_SUBJECT_APPROVAL_REQUIRED')
        issuer=binding['issuer_ref']
        if (type(issuer) is not dict or set(issuer)!={'kind','id','revision','sha256'} or issuer['kind']!='EVD'
                or type(issuer['revision']) is not int or not 1<=issuer['revision']<2**31
                or type(issuer['id']) is not str or not issuer['id'] or type(issuer['sha256']) is not str
                or re.fullmatch('[0-9a-f]{64}',issuer['sha256']) is None):raise ValueError('C_OWNED_ISSUER_REFERENCE_REQUIRED')
    if ({b['subject'] for b in bindings}!={'owner','other-approved-test-subject'}
            or len({b['principal_sha256'] for b in bindings})!=2 or len({b['credential_env'] for b in bindings})!=2):
        raise ValueError('C_OWNED_TWO_DISTINCT_APPROVED_SUBJECTS_REQUIRED')
    cases=[];missing=[]
    for op in values['stored_operations']:
        route=support.get('operations',{}).get(op)
        if route is None or route['dedicated_route_in_source'] is not True:
            missing.append({'operation':op,'reason':'NO_REVIEWED_DEDICATED_SOURCE_ROUTE_OR_EFFECT_BINDING'});continue
        cases.extend([{'operation':op,'subject':subject,'object':'fresh-owned-object-reference-only',
            'expected_authorization':expected,'dispatch_enabled':False}
            for subject,expected in (('owner','allowed'),('other-approved-test-subject','denied'))])
    return {'schema':'guard-sglang-approved-owned-subject-inputs/1','version':env.engine.version,
        'environment_ref':env.ref().model_dump(mode='json'),'policy_ref':policy.ref().model_dump(mode='json'),
        'target_sha256':target_sha256,'session':session,'bindings':bindings,'declared_cases':cases,
        'unsupported_or_unreviewed_operations':missing,'support_probe_sha256':sha256_hex(canonical_json(support)),
        'credential_values_present':False,'credentials_issued':False,'HTTP_dispatch_enabled':False,
        'effective_subject_authenticated':False,'object_authorization_verified':False,'whole_check_verified':False,
        'required_before_actual_cases':['actual issuer evidence and runtime credential injection','current source/exposure/target binding',
            'actual object-owner and operation decision producer','main persistent per-operation dispatch ledger',
            'real worker/cleanup/clock originals']}
