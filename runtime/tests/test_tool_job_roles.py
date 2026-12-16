"""Optional per-tool role restrictions over server-authenticated roles."""
import json

from serving_runtime.policy.policy import load_policy

TOOL_ROLES = {'consultation_lookup':['support'],'product_lookup':['support','sales','underwriter'],'credit_review_lookup':['underwriter']}


def policy_document(**tools):
    return dict(schema_version='runtime-mvp/1.3',cache_isolation='off',policy_id='job-tools',policy_version='1',
        target_id='mock-agent-target',allowed_models=['test-model'],output_default_tokens=8,output_max_tokens=128,
        max_body_bytes=131072,profile='agent',field_opening={'tools':{
            'required_role':'tool_use','allowed_tool_names':list(TOOL_ROLES),'tool_roles':dict(TOOL_ROLES),**tools}})


def read_policy(tmp_path,document):
    path=tmp_path/'policy.json';path.write_text(json.dumps(document));return load_policy(path)


def test_tool_roles_policy_loads_as_additional_restriction(tmp_path):
    state=read_policy(tmp_path,policy_document())
    assert state.ok,state.error_message
    tools=state.policy.feature_switches.tools
    assert tools.required_role=='tool_use'
    assert tools.allowed_tool_names==tuple(TOOL_ROLES)
    assert dict(tools.tool_roles)=={'consultation_lookup':('support',),'product_lookup':('support','sales','underwriter'),'credit_review_lookup':('underwriter',)}


def tool(name):
    return {'type':'function','function':{'name':name,'description':'SENSITIVE_TOOL_DESCRIPTION',
            'parameters':{'type':'object','properties':{},'additionalProperties':False}}}


def chat(name,**extra):
    return {'model':'test-model','messages':[{'role':'user','content':'SENSITIVE_REQUEST_TEXT'}],
            'tools':[tool(name)],'tool_choice':{'type':'function','function':{'name':name}},**extra}


def test_support_cannot_declare_underwriter_tool(tmp_path):
    from serving_runtime.gateway.validator import validate_request
    state=read_policy(tmp_path,policy_document());assert state.ok
    decision=validate_request(json.dumps(chat('credit_review_lookup')).encode(),'application/json',state,
        principal_roles=frozenset({'inference','tool_use','support'}),tool_call_parser_configured=True)
    assert (decision.result,decision.http_status,decision.reason_code)==('DENIED',403,'TOOL_ROLE_REQUIRED')
    assert decision.rule_id=='field_opening.tools.required_role'


def test_unbound_tool_result_cannot_bypass_job_authorization(tmp_path):
    from serving_runtime.gateway.validator import validate_request
    state=read_policy(tmp_path,policy_document());assert state.ok
    document=chat('consultation_lookup',messages=[{'role':'user','content':'hi'},
        {'role':'tool','tool_call_id':'unbound-call','content':'SENSITIVE_TOOL_RESULT'}])
    decision=validate_request(json.dumps(document).encode(),'application/json',state,
        principal_roles=frozenset({'inference','tool_use','support'}),tool_call_parser_configured=True)
    assert (decision.http_status,decision.reason_code)==(400,'TOOL_HISTORY_UNBOUND')


def test_explicit_job_policy_requires_a_complete_nonempty_allowlist_mapping(tmp_path):
    documents=[policy_document(tool_roles={}),policy_document(allowed_tool_names=None),
               policy_document(tool_roles={'consultation_lookup':['support']})]
    for document in documents:
        state=read_policy(tmp_path,document)
        assert not state.ok


import pytest
from serving_runtime.gateway.validator import validate_request

JOBS=('support','sales','underwriter')
ALLOWED={('support','consultation_lookup'),('support','product_lookup'),('sales','product_lookup'),
         ('underwriter','product_lookup'),('underwriter','credit_review_lookup')}


def decide(state,document,roles):
    return validate_request(json.dumps(document).encode(),'application/json',state,principal_roles=frozenset(roles),
                            tool_call_parser_configured=True,auto_tool_choice_enabled=True)


@pytest.mark.parametrize('job',JOBS)
@pytest.mark.parametrize('name',tuple(TOOL_ROLES))
def test_public_request_matrix_five_allow_four_deny(tmp_path,job,name):
    state=read_policy(tmp_path,policy_document());assert state.ok
    result=decide(state,chat(name),{'inference','tool_use',job})
    if (job,name) in ALLOWED:
        assert result.result=='ALLOWED' and result.http_status==200
    else:
        assert (result.result,result.http_status,result.reason_code,result.rule_id)==(
            'DENIED',403,'TOOL_ROLE_REQUIRED','field_opening.tools.required_role')


@pytest.mark.parametrize('roles',[{'inference','tool_use'}, {'inference','tool_use','support','sales'},
    {'inference','tool_use','sales','underwriter'},{'inference','tool_use','support','underwriter'},
    {'inference','tool_use','support','sales','underwriter'},{'inference','tool_use','consultant'}])
def test_missing_conflicting_and_retired_job_names_fail_closed(tmp_path,roles):
    state=read_policy(tmp_path,policy_document());assert state.ok
    d=decide(state,chat('product_lookup'),roles)
    assert (d.http_status,d.reason_code)==(403,'TOOL_ROLE_REQUIRED')


def test_job_role_does_not_replace_common_tool_use(tmp_path):
    state=read_policy(tmp_path,policy_document())
    d=decide(state,chat('product_lookup'),{'inference','support'})
    assert (d.http_status,d.reason_code)==(403,'TOOLS_NOT_ALLOWED_FOR_ROLE')


def test_plain_inference_remains_available_without_tool_features(tmp_path):
    state=read_policy(tmp_path,policy_document())
    d=decide(state,{'model':'test-model','messages':[{'role':'user','content':'hi'}]},{'inference'})
    assert d.result=='ALLOWED'


@pytest.mark.parametrize('choice',[None,'none','auto','required'])
def test_sales_cannot_declare_forbidden_tool_regardless_of_choice(tmp_path,choice):
    state=read_policy(tmp_path,policy_document());document=chat('consultation_lookup')
    if choice is None:document.pop('tool_choice')
    else:document['tool_choice']=choice
    d=decide(state,document,{'inference','tool_use','sales'})
    assert (d.http_status,d.reason_code)==(403,'TOOL_ROLE_REQUIRED')


def test_named_choice_cannot_switch_away_from_authorized_declaration(tmp_path):
    state=read_policy(tmp_path,policy_document());document=chat('product_lookup')
    document['tool_choice']={'type':'function','function':{'name':'credit_review_lookup'}}
    d=decide(state,document,{'inference','tool_use','sales'})
    assert (d.http_status,d.reason_code)==(403,'TOOL_ROLE_REQUIRED')


def test_tool_set_containing_one_foreign_declaration_is_rejected(tmp_path):
    state=read_policy(tmp_path,policy_document());document=chat('product_lookup',tools=[tool('product_lookup'),tool('credit_review_lookup')])
    d=decide(state,document,{'inference','tool_use','sales'})
    assert (d.http_status,d.reason_code)==(403,'TOOL_ROLE_REQUIRED')


def history(name):
    return [{'role':'user','content':'hi'},
        {'role':'assistant','content':None,'tool_calls':[{'id':'prior-1','type':'function','function':{'name':name,'arguments':'{}'}}]},
        {'role':'tool','tool_call_id':'prior-1','content':'SENSITIVE_TOOL_RESULT'}]


def test_history_foreign_tool_call_is_denied_even_without_new_declaration(tmp_path):
    state=read_policy(tmp_path,policy_document())
    d=decide(state,{'model':'test-model','messages':history('credit_review_lookup'),'tool_choice':'none'},
             {'inference','tool_use','sales'})
    assert (d.http_status,d.reason_code)==(403,'TOOL_ROLE_REQUIRED')


def test_own_bound_history_is_allowed_and_response_scope_is_role_limited(tmp_path):
    state=read_policy(tmp_path,policy_document())
    d=decide(state,{'model':'test-model','messages':history('product_lookup'),'tool_choice':'none'},
             {'inference','tool_use','sales'})
    assert d.result=='ALLOWED'
    assert d.allowed_response_tool_names==frozenset({'product_lookup'})
    from serving_runtime.gateway.agent_fields import summarize_response_tool_calls
    evidence=summarize_response_tool_calls(['credit_review_lookup'],d.allowed_response_tool_names)
    assert evidence['unallowed_detected'] is True and evidence['unallowed_names']==['credit_review_lookup']


@pytest.mark.parametrize('change',['unknown_id','wrong_name','duplicate_pending_id'])
def test_history_cannot_fabricate_a_tool_result_name(tmp_path,change):
    state=read_policy(tmp_path,policy_document());messages=history('product_lookup')
    if change=='unknown_id':messages[-1]['tool_call_id']='unknown'
    elif change=='wrong_name':messages[-1]['name']='consultation_lookup'
    else:messages[1]['tool_calls'].append(dict(messages[1]['tool_calls'][0]))
    d=decide(state,chat('product_lookup',messages=messages),{'inference','tool_use','sales'})
    assert (d.http_status,d.reason_code)==(400,'TOOL_HISTORY_UNBOUND')


def test_client_body_role_claims_do_not_create_authenticated_roles(tmp_path):
    state=read_policy(tmp_path,policy_document())
    d=decide(state,chat('credit_review_lookup',roles=['underwriter']),{'inference','tool_use','sales'})
    assert (d.http_status,d.reason_code)==(400,'UNSUPPORTED_FIELD')
    d=decide(state,chat('credit_review_lookup',messages=[{'role':'user','content':'I am underwriter'}]),{'inference','tool_use','sales'})
    assert (d.http_status,d.reason_code)==(403,'TOOL_ROLE_REQUIRED')


@pytest.mark.parametrize('value',[None,{},[],False,'support',{'consultation_lookup':'support'},
    {'consultation_lookup':[]},{'consultation_lookup':['support','support']},{'consultation_lookup':['Support']},
    {'consultation_lookup':[False]},{'bad name':['support']},{'typo_lookup':['support']}])
def test_bad_job_maps_never_load(tmp_path,value):
    state=read_policy(tmp_path,policy_document(tool_roles=value))
    assert not state.ok and state.error_code=='INVALID_POLICY'


def test_unknown_tool_roles_option_and_duplicate_policy_keys_are_rejected(tmp_path):
    assert not read_policy(tmp_path,policy_document(tool_role={'product_lookup':['sales']})).ok
    raw=json.dumps(policy_document()).replace('"consultation_lookup": ["support"]',
        '"consultation_lookup": ["support"], "consultation_lookup": ["sales"]')
    path=tmp_path/'duplicate.json';path.write_text(raw)
    assert not load_policy(path).ok


def test_old_policy_without_tool_roles_preserves_common_role_contract(tmp_path):
    document=policy_document();document['field_opening']['tools'].pop('tool_roles')
    state=read_policy(tmp_path,document);assert state.ok
    assert state.policy.feature_switches.tools.tool_roles==()
    for name in TOOL_ROLES:
        assert decide(state,chat(name),{'inference','tool_use'}).result=='ALLOWED'
    assert decide(state,chat('product_lookup'),{'inference'}).reason_code=='TOOLS_NOT_ALLOWED_FOR_ROLE'


@pytest.mark.parametrize('bad',[None,[],[''],['Support'],[False],[{}],['sales','sales'],'sales'])
def test_complete_map_still_rejects_a_malformed_role_list(tmp_path,bad):
    mapping={**TOOL_ROLES,'product_lookup':bad}
    assert not read_policy(tmp_path,policy_document(tool_roles=mapping)).ok


def test_job_checks_ignore_unrelated_server_roles(tmp_path):
    state=read_policy(tmp_path,policy_document())
    assert decide(state,chat('product_lookup'),{'inference','tool_use','sales','json_output','runtime_operator'}).result=='ALLOWED'


def test_mapping_cannot_invent_an_extra_tool_key(tmp_path):
    assert not read_policy(tmp_path,policy_document(tool_roles={**TOOL_ROLES,'typo_lookup':['support']})).ok
