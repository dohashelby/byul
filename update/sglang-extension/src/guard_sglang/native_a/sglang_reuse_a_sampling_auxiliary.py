"""Bounded selected seed and native stop-window metadata; no contents read."""
from .sglang_reuse_a_request_options_sensor import _read
from .sglang_reuse_a_sampling_worker import classify_sampling_scalar

FIELDS=('sampling_seed','stop_str_max_len','stop_regex_max_len')
KINDS={'absent','none','bool','int','int_out_of_range','finite_float','nan',
       'positive_infinity','negative_infinity','unsupported'}


def auxiliary_snapshot(owner,fields,*,normalization_tokenizer_present=None):
    result={}
    for name in FIELDS:
        found,value=_read(owner,name,fields,allow_slots=True)
        kind='absent' if not found else classify_sampling_scalar(value)
        result[name]=dict(present=found,kind=kind,value=value if kind in {'bool','int','finite_float'} else None)
    return dict(schema='guard-sglang-sampling-auxiliary-metadata/1',scalars=result,
        normalization_tokenizer_present=normalization_tokenizer_present,
        units=dict(sampling_seed='signed_integer_seed',
            stop_str_max_len=('token_count' if normalization_tokenizer_present else 'unicode_character_count')
                if type(normalization_tokenizer_present) is bool else None,
            stop_regex_max_len='regex_character_upper_bound'),
        producer_authenticated=False,token_values_observed=False,device_values_verified=False)


def valid_auxiliary(value):
    keys={'schema','scalars','normalization_tokenizer_present','units',
          'producer_authenticated','token_values_observed','device_values_verified'}
    if (type(value) is not dict or set(value)!=keys or value['schema']!='guard-sglang-sampling-auxiliary-metadata/1'
            or type(value['scalars']) is not dict or set(value['scalars'])!=set(FIELDS)
            or value['normalization_tokenizer_present'] is not None and type(value['normalization_tokenizer_present']) is not bool
            or type(value['units']) is not dict or set(value['units'])!=set(FIELDS)
            or any(value[k] is not False for k in ('producer_authenticated','token_values_observed','device_values_verified'))):return False
    units=value['units'];tokenizer=value['normalization_tokenizer_present']
    expected=('token_count' if tokenizer else 'unicode_character_count') if type(tokenizer) is bool else None
    if units!=dict(sampling_seed='signed_integer_seed',stop_str_max_len=expected,stop_regex_max_len='regex_character_upper_bound'):return False
    for row in value['scalars'].values():
        if (type(row) is not dict or set(row)!={'present','kind','value'} or type(row['present']) is not bool
                or type(row['kind']) is not str or row['kind'] not in KINDS):return False
        kind,item=row['kind'],row['value']
        if kind=='absent':
            if row['present'] or item is not None:return False
        elif not row['present']:return False
        elif kind=='bool':
            if type(item) is not bool:return False
        elif kind=='int':
            if type(item) is not int or not -(2**63)<=item<2**63:return False
        elif kind=='finite_float':
            import math
            if type(item) is not float or not math.isfinite(item):return False
        elif item is not None:return False
    return True


def request_count_snapshot(owner,fields):
    """Read only known primitive count metadata, never collection contents."""
    result={}
    for name in ('parallel_sample_num','is_single','batch_size'):
        found,value=_read(owner,name,fields,allow_slots=True)
        kind='absent' if not found else classify_sampling_scalar(value)
        result[name]=dict(present=found,kind=kind,value=value if kind in {'bool','int'} else None)
        if kind=='finite_float':result[name]['kind']='unsupported'
    return dict(schema='guard-sglang-native-request-count/1',fields=result,
        observation_boundary='before_original_tokenized_object_creation',
        producer_authenticated=False,actual_fanout_verified=False,device_values_verified=False)


def valid_request_count(value):
    if (type(value) is not dict or set(value)!={'schema','fields','observation_boundary',
            'producer_authenticated','actual_fanout_verified','device_values_verified'}
            or value['schema']!='guard-sglang-native-request-count/1'
            or value['observation_boundary']!='before_original_tokenized_object_creation'
            or type(value['fields']) is not dict or set(value['fields'])!={'parallel_sample_num','is_single','batch_size'}
            or any(value[k] is not False for k in ('producer_authenticated','actual_fanout_verified','device_values_verified'))):return False
    for row in value['fields'].values():
        if (type(row) is not dict or set(row)!={'present','kind','value'} or type(row['present']) is not bool
                or type(row['kind']) is not str or row['kind'] not in KINDS-{'finite_float'}):return False
        kind,item=row['kind'],row['value']
        if kind=='absent':
            if row['present'] or item is not None:return False
        elif not row['present']:return False
        elif kind=='bool':
            if type(item) is not bool:return False
        elif kind=='int':
            if type(item) is not int or not -(2**63)<=item<2**63:return False
        elif item is not None:return False
    return True
