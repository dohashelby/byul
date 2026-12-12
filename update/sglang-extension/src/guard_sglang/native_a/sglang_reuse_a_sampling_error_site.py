"""Bounded native exception origin metadata; never exception text or args."""
import dis,types


def value_error_site(error,code):
    """Inspect an already existing exact ValueError traceback without formatting.

    A matching CALL frame is not a matching RAISE. A nested/helper exception,
    recursive ambiguity or bounded traceback remains unqualified. The caller
    must preserve its original bare raise and current source qualification.
    """
    result=dict(kind='other_exception',source_frame_count=0,traceback_bound_reached=False,
        instruction_offset=None,original_raise_instruction_observed=False)
    if type(error) is not ValueError or type(code) is not types.CodeType:return result
    result['kind']='value_error'
    try:
        current=BaseException.__dict__['__traceback__'].__get__(error,ValueError);matches=[];depth=0
        while type(current) is types.TracebackType and depth<16:
            if current.tb_frame.f_code is code:matches.append(current.tb_lasti)
            current=current.tb_next;depth+=1
        result['traceback_bound_reached']=current is not None
        result['source_frame_count']=len(matches)
        if len(matches)!=1 or current is not None:return result
        offset=matches[0]
        allowed={instruction.offset for instruction in dis.get_instructions(code) if instruction.opname=='RAISE_VARARGS'}
        if offset not in allowed:return result
        result['instruction_offset']=offset;result['original_raise_instruction_observed']=True
    except BaseException:
        return dict(kind='value_error',source_frame_count=0,traceback_bound_reached=False,
            instruction_offset=None,original_raise_instruction_observed=False)
    return result


def valid_error_site(value):
    keys={'kind','source_frame_count','traceback_bound_reached','instruction_offset','original_raise_instruction_observed'}
    if (type(value) is not dict or set(value)!=keys or value['kind'] not in {'value_error','other_exception'}
            or type(value['source_frame_count']) is not int or not 0<=value['source_frame_count']<=16
            or type(value['traceback_bound_reached']) is not bool or type(value['original_raise_instruction_observed']) is not bool):return False
    known=value['original_raise_instruction_observed'];offset=value['instruction_offset']
    if value['kind']=='other_exception':return value['source_frame_count']==0 and not value['traceback_bound_reached'] and offset is None and not known
    if known:return value['kind']=='value_error' and value['source_frame_count']==1 and not value['traceback_bound_reached'] and type(offset) is int and 0<=offset<2**31
    return offset is None
