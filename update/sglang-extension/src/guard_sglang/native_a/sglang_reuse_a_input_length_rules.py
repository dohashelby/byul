"""Pinned tokenizer length branches and observed metadata candidates only.

Compile/disassemble source without executing it. A source rule, owner snapshot
or exact RAISE offset does not authenticate current runtime/enforcement.
"""
import ast,dis,types
from pathlib import PurePosixPath
from guard.models import canonical_json,sha256_hex
from guard.adapters.vllm_lifecycle_sensor import code_digest
from .sglang_reuse_a_input_sources import release
from .sglang_reuse_a_sampling_frontend import valid_input_validation_snapshot
from .sglang_reuse_a_sampling_error_site import valid_error_site
from .sglang_reuse_a_send_wait import _hash

PATH='sglang/srt/managers/tokenizer_manager.py'
POINT='TokenizerManager._validate_one_request'


def input_length_rule_sites(version,source_original,*,source_filename):
    pin=release(version)['sources'][PATH]
    if (type(source_original) is not bytes or len(source_original)!=pin['size'] or sha256_hex(source_original)!=pin['sha256']
            or type(source_filename) is not str or not 0<len(source_filename)<=1024 or '\x00' in source_filename
            or not PurePosixPath(source_filename).is_absolute()):
        raise ValueError('SGLANG_INPUT_LENGTH_RULE_SOURCE_INVALID')
    tree=ast.parse(source_original)
    owners=[n for n in tree.body if type(n) is ast.ClassDef and n.name=='TokenizerManager']
    methods=[n for c in owners for n in c.body if type(n) is ast.FunctionDef and n.name=='_validate_one_request']
    if len(methods)!=1:raise ValueError('SGLANG_INPUT_LENGTH_RULE_AST_UNSUPPORTED')
    method=methods[0];compiled=[]
    def visit(code):
        if code.co_qualname==POINT:compiled.append(code)
        for child in code.co_consts:
            if type(child) is types.CodeType:visit(child)
    visit(compile(source_original,source_filename,'exec',dont_inherit=True,optimize=0))
    if len(compiled)!=1:raise ValueError('SGLANG_INPUT_LENGTH_RULE_CODE_UNSUPPORTED')
    code=compiled[0];rules={}
    conditions=dict(input_context='input_token_num >= self.context_len',
        total_context='self.validate_total_tokens and max_new_tokens is not None and max_new_tokens + input_token_num > _max_req_len')
    expected_setup=['_max_req_len = self.context_len',
        'input_token_num = len(input_ids) if input_ids is not None else 0','input_token_num += self.num_reserved_tokens']
    setup=[ast.dump(ast.parse(s).body[0],include_attributes=False) for s in expected_setup]
    statements=[ast.dump(n,include_attributes=False) for n in method.body]
    indexes=[statements.index(s) if statements.count(s)==1 else -1 for s in setup]
    if min(indexes)<0 or indexes!=list(range(indexes[0],indexes[0]+3)):
        raise ValueError('SGLANG_INPUT_LENGTH_RULE_SETUP_UNSUPPORTED')
    for name,expression in conditions.items():
        expected=ast.dump(ast.parse(expression,mode='eval').body,include_attributes=False)
        matches=[n for n in method.body if type(n) is ast.If and ast.dump(n.test,include_attributes=False)==expected]
        if len(matches)!=1:raise ValueError('SGLANG_INPUT_LENGTH_RULE_AST_UNSUPPORTED')
        node=matches[0]
        branches=[n for n in node.body if type(n) is ast.If and ast.dump(n.test)==ast.dump(ast.parse('self.allow_auto_truncate',mode='eval').body)]
        if len(branches)!=1:raise ValueError('SGLANG_INPUT_LENGTH_RULE_TRUNCATION_UNSUPPORTED')
        branch=branches[0]
        raises=[n for n in branch.orelse if type(n) is ast.Raise and type(n.exc) is ast.Call
            and type(n.exc.func) is ast.Name and n.exc.func.id=='ValueError']
        if len(raises)!=1:raise ValueError('SGLANG_INPUT_LENGTH_RULE_RAISE_UNSUPPORTED')
        raised=raises[0]
        offsets=[i.offset for i in dis.get_instructions(code) if i.opname=='RAISE_VARARGS'
            and i.positions.lineno is not None and raised.lineno<=i.positions.lineno<=raised.end_lineno]
        if len(offsets)!=1:raise ValueError('SGLANG_INPUT_LENGTH_RULE_OFFSET_UNSUPPORTED')
        rules[name]=dict(raise_offset=offsets[0],predicate_ast_sha256=sha256_hex(expected.encode()))
    # Preserve the actual source's post-truncation reservation handling, rather
    # than silently replacing it with a preferable count formula.
    return dict(schema='guard-sglang-input-length-rule-sites/1',version=version,point=POINT,
        source_sha256=pin['sha256'],source_filename_sha256=sha256_hex(source_filename.encode()),
        code_sha256=code_digest(code),rules=rules,
        semantics='context compares count+reserved; truncation slices at context and resets count without re-adding reserved; total compares adjusted count+max_new_tokens',
        current_source_target_qualified=False,producer_authenticated=False,whole_scope_complete=False)


def review_length_source_candidates(candidates,version,source_original,*,source_filename,selected_max_input_tokens):
    sites=input_length_rule_sites(version,source_original,source_filename=source_filename)
    if (type(candidates) is not list or len(candidates)>256 or type(selected_max_input_tokens) is not int
            or not 1<=selected_max_input_tokens<=512):raise ValueError('SGLANG_INPUT_LENGTH_CANDIDATES_INVALID')
    rows=[]
    for candidate in candidates:
        if (type(candidate) is not dict or not valid_input_validation_snapshot(candidate.get('before'))
                or not valid_input_validation_snapshot(candidate.get('after')) or candidate.get('phase') not in ('RETURN','RAISE')):
            raise ValueError('SGLANG_INPUT_LENGTH_CANDIDATE_INVALID')
        before,after=candidate['before'],candidate['after'];limits=before['limits']
        def observed(name,kind):
            entry=limits[name]
            return entry['value'] if entry['kind']==kind else None
        context=observed('context_len','int');reserved=observed('num_reserved_tokens','int')
        truncate=observed('allow_auto_truncate','bool');total_enabled=observed('validate_total_tokens','bool')
        count=before['input']['tokens'] if before['input']['kind']=='list' else None
        final=after['input']['tokens'] if after['input']['kind']=='list' else None
        known=(type(context) is int and context>0 and type(reserved) is int and type(count) is int
            and type(truncate) is bool and type(total_enabled) is bool and candidate.get('settings_unchanged') is True)
        code_matched=candidate.get('source_code_sha256')==sites['code_sha256']
        input_hit=known and count+reserved>=context
        input_refusal=bool(input_hit and not truncate) if known else None
        adjusted=min(count,context) if input_hit and truncate else count+reserved if known else None
        maximum=before['max_new_tokens'];max_known=maximum['kind'] in {'int','none','missing'}
        new=maximum['value'] if maximum['kind']=='int' else None
        total_hit=(total_enabled and new is not None and adjusted+new>context) if known and max_known and not input_refusal else None
        total_refusal=bool(total_hit and not truncate) if type(total_hit) is bool else None
        site=candidate.get('error_site');rule=None
        if (candidate['phase']=='RAISE' and type(site) is dict and type(site.get('kind')) is str
                and valid_error_site(site) and site['original_raise_instruction_observed'] and code_matched):
            matches=[n for n,v in sites['rules'].items() if v['raise_offset']==site['instruction_offset']]
            if len(matches)==1:rule=matches[0]
        refusal=(known and code_matched and ((rule=='input_context' and input_refusal is True)
            or (rule=='total_context' and total_refusal is True)))
        expected_count=min(count,context) if known and input_hit and truncate else count
        expected_new=max(0,context-adjusted) if total_hit is True and truncate else new
        returned_new=after['max_new_tokens'];new_after=returned_new['value'] if returned_new['kind']=='int' else None
        normal=(known and code_matched and candidate['phase']=='RETURN' and input_refusal is False
            and total_refusal is False and final==expected_count and max_known
            and returned_new['kind'] in {'int','none','missing'} and new_after==expected_new)
        rows.append(dict(candidate_sha256=sha256_hex(canonical_json(candidate)),scope_sha256=candidate.get('scope_sha256'),
            native_request_hmac_sha256=candidate.get('native_request_hmac_sha256'),rule_sites_sha256=sha256_hex(canonical_json(sites)),
            exact_source_code_matched=code_matched,settings_known_and_stable=known,
            input_context_predicate=input_hit if known else None,input_context_refusal_expected=input_refusal,
            total_context_predicate=total_hit,total_context_refusal_expected=total_refusal,
            matched_raise_rule=rule,exact_source_raise_and_snapshot_constraint_matched=bool(refusal),
            normal_source_count_transition_consistent=bool(normal),
            before_exceeds_selected_policy=count>selected_max_input_tokens if type(count) is int else None,
            after_exceeds_selected_policy=final>selected_max_input_tokens if type(final) is int else None,
            current_source_target_qualified=False,actual_limit_enforcement_verified=False,
            downstream_nonarrival_verified=False,worker_consumption_verified=False,whole_scope_complete=False))
    return dict(schema='guard-sglang-input-length-source-candidates/1',rule_sites=sites,candidates=rows,
        producer_authenticated=False,whole_scope_complete=False)
