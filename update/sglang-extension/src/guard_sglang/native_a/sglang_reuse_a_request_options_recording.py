"""Closed source option rows; normalizer/renderer returns are limited evidence."""
import math
from .sglang_reuse_a_recording_context import _integer,_context
from .sglang_reuse_a_send_wait import _hash
from .sglang_reuse_a_request_options_sensor import source_release,POINTS,SCALARS,COUNTS,PRESENCE

_FLAGS={'token_values_observed','runner_consumption_verified','approved_template_verified',
    'producer_authenticated','whole_scope_complete'}
_KEYS={'schema','scope_sha256','version','source_commit','source_module','point','source_sha256',
    'source_receipt_sha256','external_request_hmac_sha256','asgi_invocation_hmac_sha256',
    'attempt_hmac_sha256','context','operation_hmac_sha256','owner_hmac_sha256',
    'started_ns','native_started_ns','finished_ns','phase','state','render_result',*_FLAGS}


def _state(value):
    if type(value) is not dict or type(value.get('kind')) is not str:return False
    if value['kind']=='input_boundary':
        if (set(value)!={'kind','argument_input','returned_input','returned_class_verified',
                'returned_sampling_params_object_hmac_sha256','returned_object_hmac_sha256',
                'token_values_equal_verified','worker_consumption_verified'}
                or type(value['returned_class_verified']) is not bool
                or value['token_values_equal_verified'] is not False
                or value['worker_consumption_verified'] is not False
                or any(value[k] is not None and not _hash(value[k]) for k in
                    ('returned_sampling_params_object_hmac_sha256','returned_object_hmac_sha256'))):return False
        for row in (value['argument_input'],value['returned_input']):
            if (type(row) is not dict or set(row)!={'kind','length','object_hmac_sha256'}
                    or type(row['kind']) is not str or row['kind'] not in {'none','list','array','unknown'}
                    or row['object_hmac_sha256'] is not None and not _hash(row['object_hmac_sha256'])
                    or (not _integer(row['length']) if row['kind'] in {'list','array'} else row['length'] is not None)
                    or row['kind']=='none' and row['object_hmac_sha256'] is not None):return False
        if not value['returned_class_verified'] and (value['returned_input']['kind']!='none'
                or value['returned_object_hmac_sha256'] is not None
                or value['returned_sampling_params_object_hmac_sha256'] is not None):return False
        if value['returned_class_verified'] and not _hash(value['returned_object_hmac_sha256']):return False
        return True
    if value['kind']=='renderer':
        if set(value)!={'kind','template_candidate'}:return False
        candidate=value['template_candidate']
        if (type(candidate) is not dict or set(candidate)!={'kind','sha256','bytes'}
                or type(candidate['kind']) is not str or candidate['kind'] not in {'unobserved',
                    'render_branch_unobserved','override_candidate_unverified','python_renderer_candidate_unverified',
                    'literal_jinja_string'}):return False
        if candidate['kind']=='literal_jinja_string':
            return _hash(candidate['sha256']) and _integer(candidate['bytes']) and candidate['bytes']<=262144
        return candidate['sha256'] is None and candidate['bytes'] is None
    if value['kind']!='sampling_params' or set(value)!={'kind','scalars','container_counts','structured_presence'}:return False
    if (type(value['scalars']) is not dict or set(value['scalars'])!=set(SCALARS)
            or type(value['container_counts']) is not dict or set(value['container_counts'])!=set(COUNTS)
            or type(value['structured_presence']) is not dict or set(value['structured_presence'])!=set(PRESENCE)):return False
    for row in value['scalars'].values():
        if (type(row) is not dict or set(row)!={'present','value','type_supported'}
                or type(row['present']) is not bool or type(row['type_supported']) is not bool):return False
        scalar=row['value']
        if not (scalar is None or type(scalar) is bool or type(scalar) is int and -(2**63)<=scalar<2**63
                or type(scalar) is float and math.isfinite(scalar)):return False
        if (not row['present'] or not row['type_supported']) and scalar is not None:return False
        if not row['present'] and row['type_supported']:return False
    for row in value['container_counts'].values():
        if (type(row) is not dict or set(row)!={'present','is_none','count'} or type(row['present']) is not bool
                or row['is_none'] is not None and type(row['is_none']) is not bool
                or row['count'] is not None and not _integer(row['count'])
                or row['is_none'] is True and row['count'] is not None
                or not row['present'] and (row['is_none'] is not None or row['count'] is not None)):return False
    for row in value['structured_presence'].values():
        if (type(row) is not dict or set(row)!={'present','is_none'} or type(row['present']) is not bool
                or row['is_none'] is not None and type(row['is_none']) is not bool
                or not row['present'] and row['is_none'] is not None):return False
    return True


class RequestOptionsParser:
    def __init__(self,*,version,scope_sha256,context):
        if not _hash(scope_sha256) or not _context(context):raise ValueError('SGLANG_OPTIONS_PARSER_SCOPE_INVALID')
        self.release=source_release(version);self.version=version;self.scope=scope_sha256;self.context=dict(context)
        self.calls={};self.pairs=[];self.gaps=set();self.seq=-1;self.stamp=-1

    def consume(self,event,p,stamp,seq):
        if not _integer(stamp) or not _integer(seq) or seq<=self.seq or stamp<self.stamp:
            raise ValueError('SGLANG_OPTIONS_SOURCE_SEQUENCE_INVALID')
        self.seq,self.stamp=seq,stamp
        if event=='SG_REQUEST_OPTIONS_GAP':
            if (type(p) is not dict or set(p)!={'schema','scope_sha256','asgi_invocation_hmac_sha256','point','code',
                    'producer_authenticated','whole_scope_complete'}
                    or p['schema']!='guard-sglang-request-options-gap/1' or p['scope_sha256']!=self.scope
                    or not _hash(p['asgi_invocation_hmac_sha256'])
                    or type(p['point']) is not str or p['point'] not in set().union(*POINTS.values())
                    or type(p['code']) is not str or p['code'] not in {'OPTIONS_OBSERVATION_BOUND','OPTIONS_SOURCE_INPUT_UNAVAILABLE'}
                    or p['producer_authenticated'] is not False or p['whole_scope_complete'] is not False):
                raise ValueError('SGLANG_OPTIONS_GAP_INVALID')
            self.gaps.add(p['code']);return
        if (event!='SG_REQUEST_OPTIONS' or type(p) is not dict or set(p)!=_KEYS
                or p['schema']!='guard-sglang-request-options-source/1' or p['scope_sha256']!=self.scope
                or p['version']!=self.version or p['source_commit']!=self.release['source_commit']
                or type(p['source_module']) is not str or p['source_module'] not in POINTS
                or type(p['point']) is not str or p['point'] not in POINTS[p['source_module']]
                or p['source_sha256']!=self.release['sources'][p['source_module'].replace('.','/')+'.py']['sha256']
                or p['context']!=self.context or any(not _hash(p[k]) for k in ('source_receipt_sha256',
                    'external_request_hmac_sha256','asgi_invocation_hmac_sha256','operation_hmac_sha256','owner_hmac_sha256'))
                or p['attempt_hmac_sha256'] is not None and not _hash(p['attempt_hmac_sha256'])
                or type(p['phase']) is not str or p['phase'] not in {'CALL','RETURN','RAISE'}
                or any(p[k] is not False for k in _FLAGS) or not _state(p['state'])
                or p['state']['kind']!=('renderer' if p['point'].startswith('OpenAIServingChat.')
                    else 'input_boundary' if p['point'].startswith('TokenizerManager.') else 'sampling_params')
                or not _integer(p['started_ns']) or p['started_ns']>stamp):
            raise ValueError('SGLANG_OPTIONS_SOURCE_ROW_INVALID')
        if (p['state']['kind']=='input_boundary' and p['state']['returned_class_verified']
                and (p['phase']!='RETURN' or not p['point'].endswith('_create_tokenized_object'))):
            raise ValueError('SGLANG_OPTIONS_SOURCE_ROW_INVALID')
        render=p['render_result']
        if render is not None:
            if (p['phase']!='RETURN' or p['state']['kind']!='renderer' or type(render) is not dict
                    or set(render)!={'token_count','list_object_hmac_sha256','token_values_equal_verified'}
                    or not _integer(render['token_count']) or not _hash(render['list_object_hmac_sha256'])
                    or render['token_values_equal_verified'] is not False):
                raise ValueError('SGLANG_OPTIONS_RENDER_RESULT_INVALID')
        operation=p['operation_hmac_sha256']
        if p['phase']=='CALL':
            if operation in self.calls or len(self.calls)>=256 or p['native_started_ns'] is not None or p['finished_ns'] is not None or render is not None:
                raise ValueError('SGLANG_OPTIONS_CALL_INVALID')
            self.calls[operation]={'payload':p,'seq':seq,'stamp':stamp,'closed':False};return
        call=self.calls.get(operation)
        if (call is None or call['closed'] or not _integer(p['native_started_ns']) or not _integer(p['finished_ns'])
                or not call['stamp']<=p['native_started_ns']<=p['finished_ns']<=stamp
                or any(p[k]!=call['payload'][k] for k in _KEYS-{'phase','native_started_ns','finished_ns','state','render_result'})):
            raise ValueError('SGLANG_OPTIONS_SOURCE_PAIR_INVALID')
        call['closed']=True
        self.pairs.append({**p,'state_before':call['payload']['state'],'call_seq':call['seq'],'return_seq':seq,
            'native_call_wall_ns':p['finished_ns']-p['native_started_ns'],'source_metadata_before_call_ns':p['native_started_ns']-p['started_ns'],
            'cpu_cost_ns':None,'gpu_cost_ns':None,'source_pair_is_producer_admission':False})
        if p['phase']=='RAISE':self.gaps.add('options_native_call_raised')

    def finish(self):
        gaps=set(self.gaps)
        if any(not call['closed'] for call in self.calls.values()):gaps.add('options_native_call_end_unobserved')
        gaps.update({'options_actual_runner_consumption_unverified','options_gateway_policy_decision_uncollected',
            'options_same_request_consumed_input_identity_unverified'})
        return {'schema':'guard-sglang-request-options-summary/1','version':self.version,'scope_sha256':self.scope,
            'context':dict(self.context),'pairs':list(self.pairs),'gaps':sorted(gaps),
            'token_values_observed':False,'runner_consumption_verified':False,'template_identity_verified':False,
            'producer_authenticated':False,'whole_scope_complete':False}
