"""Own approved function bytes only; never import or invoke a real renderer."""
import hashlib
import os
import sys
import types
import pytest
from guard_sglang.native_b import renderer_provenance as probe,supply
from test_native_b_initialization import CONTEXT

RAW=b"class PreTrainedTokenizerBase:\n    def apply_chat_template(self, value):\n        assert value\n        return 'EXAMPLE-private-prompt-never-call'\n"


def world(monkeypatch):
    base=types.ModuleType('_EXAMPLE_renderer_digest_helper');exec(compile(supply.lifecycle_base(),'guard_lifecycle_base.py','exec'),vars(base))
    filename='/EXAMPLE/transformers/tokenization_utils_base.py'
    module=types.ModuleType(probe.SELECTED_MODULE);module.__file__=filename
    exec(compile(RAW,filename,'exec',dont_inherit=True,optimize=sys.flags.optimize),vars(module))
    context={**CONTEXT,'pid':os.getpid(),'uid':os.geteuid() if hasattr(os,'geteuid') else CONTEXT['uid']}
    monkeypatch.setattr(probe,'_read_source',lambda path,digest:(RAW,[1,2,0o100644,1000,1000,len(RAW),1,1,1]))
    return module,base.code_digest,context


def inspect(module,digest,context,**kwargs):
    return probe.inspect_selected_renderer(module.PreTrainedTokenizerBase.apply_chat_template,
        expected_source_sha256=hashlib.sha256(RAW).hexdigest(),code_digest=digest,
        context_reader=lambda:dict(context),module_table={probe.SELECTED_MODULE:module},**kwargs)


def test_actual_selected_body_matches_approved_compilation_without_calling_it_or_changing_callback(monkeypatch):
    module,digest,context=world(monkeypatch);before=sys.getprofile();result=inspect(module,digest,context)
    assert result['source_and_compiled_body_match'] and result['body_code_sha256']==result['compiled_body_code_sha256']
    assert result['module_table_scope']=='EXAMPLE_explicit_module_table' and sys.getprofile() is before
    assert not result['actual_renderer_called'] and not result['selected_template_or_request_verified']
    assert not result['sandbox_dependency_or_policy_verified'] and not result['whole_scope_complete']
    assert 'EXAMPLE-private-prompt-never-call' not in repr(result) and '/EXAMPLE/' not in repr(result)


@pytest.mark.parametrize('damage',['body','module','filename','context','private-context','source','helper-error'])
def test_wrong_actual_source_code_process_and_unknown_exception_never_become_renderer_qualification(monkeypatch,damage):
    module,digest,context=world(monkeypatch)
    if damage=='body':
        original=module.PreTrainedTokenizerBase.apply_chat_template
        replacement=compile(RAW.replace(b'assert value',b'assert not value'),module.__file__,'exec',dont_inherit=True,optimize=sys.flags.optimize)
        changed=types.ModuleType(probe.SELECTED_MODULE);exec(replacement,vars(changed))
        original.__code__=changed.PreTrainedTokenizerBase.apply_chat_template.__code__
    elif damage=='module':module.PreTrainedTokenizerBase.apply_chat_template.__module__='EXAMPLE-other'
    elif damage=='filename':module.__file__='/EXAMPLE/other.py'
    elif damage=='context':context['pid']+=1
    elif damage=='private-context':context['private']='EXAMPLE-private-credential'
    elif damage=='source':
        def missing(*args):raise ValueError('SGLANG_RENDERER_SOURCE_BYTES_OR_IDENTITY_UNVERIFIED')
        monkeypatch.setattr(probe,'_read_source',missing)
    else:
        def missing(*args):raise ValueError('SGLANG_RENDERER_SECRET_TOKEN')
        monkeypatch.setattr(probe,'_read_source',missing)
    result=inspect(module,digest,context)
    assert not result['source_and_compiled_body_match'] and result['gap']
    assert 'EXAMPLE-private-credential' not in repr(result) and 'SECRET_TOKEN' not in repr(result)


def test_duplicate_or_absent_exact_qualified_code_is_not_accepted(monkeypatch):
    _,digest,_=world(monkeypatch)
    for raw in (b'def other():pass\n',RAW+b'\n'+RAW):
        with pytest.raises(ValueError,match='EXACT_BODY_UNOBSERVED_OR_AMBIGUOUS'):
            probe.compiled_function_digest(raw,'EXAMPLE.py',code_digest=digest,optimize=sys.flags.optimize)


def test_final_in_memory_code_identity_is_rechecked_after_source_compilation(monkeypatch):
    module,digest,context=world(monkeypatch);original=probe._read_source;calls=[]
    changed=types.ModuleType(probe.SELECTED_MODULE)
    exec(compile(RAW.replace(b'assert value',b'assert not value'),module.__file__,'exec',dont_inherit=True,optimize=sys.flags.optimize),vars(changed))
    def read(path,expected):
        calls.append(path)
        if len(calls)==2:module.PreTrainedTokenizerBase.apply_chat_template.__code__=changed.PreTrainedTokenizerBase.apply_chat_template.__code__
        return original(path,expected)
    monkeypatch.setattr(probe,'_read_source',read)
    result=inspect(module,digest,context)
    assert not result['source_and_compiled_body_match'] and result['gap']=='SGLANG_RENDERER_FINAL_IDENTITY_UNVERIFIED'


@pytest.mark.parametrize('optimize',[0,1,2])
def test_original_optimization_is_applied_during_compile_only_not_a_policy_enforcement_claim(monkeypatch,optimize):
    _,digest,_=world(monkeypatch)
    compiled=probe.compiled_function_digest(RAW,'EXAMPLE.py',code_digest=digest,optimize=optimize)
    namespace={};exec(compile(RAW,'EXAMPLE.py','exec',dont_inherit=True,optimize=optimize),namespace)
    assert compiled==digest(namespace['PreTrainedTokenizerBase'].apply_chat_template.__code__)
