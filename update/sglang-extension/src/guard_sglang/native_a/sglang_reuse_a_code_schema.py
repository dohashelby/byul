"""Read-only current request-class field metadata, not code selector semantics.

Target producer is stdlib-only and needs no Guard/Pydantic/engine import. Only
three fixed field names are inspected, never annotation/field/default values,
request instances, private inputs, tensors or code bodies. Host validation
functions import existing Guard helpers lazily.
"""
import re,types

PROTOCOL='sglang.srt.entrypoints.openai.protocol'
IO='sglang.srt.managers.io_struct'
CLASSES={PROTOCOL:('ChatCompletionRequest','CompletionRequest'),IO:('GenerateReqInput',)}
ROOTS=('code_revision','mm_processor_kwargs','custom_logit_processor')
FLAGS=('code_selector_semantics_verified','request_value_consumption_verified',
    'current_target_qualified','producer_authenticated','whole_scope_complete')


def _hash(value):return type(value) is str and re.fullmatch('[0-9a-f]{64}',value) is not None


def code_request_schema(module,*,version,source_sha256,code_sha256):
    if (type(module) is not types.ModuleType or type(vars(module).get('__name__')) is not str
            or vars(module)['__name__'] not in CLASSES
            or type(version) is not str or version not in {'0.5.22','0.5.23'}
            or not _hash(source_sha256) or not _hash(code_sha256)):
        raise ValueError('SGLANG_CODE_SCHEMA_PRODUCER_INPUT_INVALID')
    name=vars(module)['__name__'];rows={}
    for point in CLASSES[name]:
        row=dict(class_available=False,field_metadata_available=False,field_metadata_kind='unknown',
            roots={k:None for k in ROOTS},extra_config_mode='unknown',custom_init=None)
        cls=vars(module).get(point)
        if isinstance(cls,type):
            # Bypass custom metaclass __getattribute__ and properties entirely.
            namespace=type.__getattribute__(cls,'__dict__')
            if namespace.get('__module__')==name:
                row['class_available']=True
                pydantic=namespace.get('__pydantic_fields__');dataclass=namespace.get('__dataclass_fields__')
                annotations=namespace.get('__annotations__')
                fields=pydantic if type(pydantic) is dict else dataclass if type(dataclass) is dict else annotations
                if type(fields) is dict and len(fields)<=512:
                    row.update(field_metadata_available=True,
                        field_metadata_kind='pydantic_fields' if type(pydantic) is dict else
                            'dataclass_fields' if type(dataclass) is dict else 'local_annotations',
                        roots={k:k in fields for k in ROOTS})
                config=namespace.get('model_config')
                if type(config) is dict:
                    extra=config.get('extra')
                    row['extra_config_mode']=extra if type(extra) is str and extra in {'allow','ignore','forbid'} else 'unspecified' if extra is None else 'unknown'
                value=namespace.get('__pydantic_custom_init__')
                row['custom_init']=value if type(value) is bool else None
        rows[point]=row
    return dict(schema='guard-sglang-current-code-request-schema/1',version=version,module=name,
        source_sha256=source_sha256,code_sha256=code_sha256,classes=rows,**{k:False for k in FLAGS})


def validate_code_request_schema(value,*,version,source_sha256):
    keys={'schema','version','module','source_sha256','code_sha256','classes',*FLAGS}
    if (type(value) is not dict or set(value)!=keys or value['schema']!='guard-sglang-current-code-request-schema/1'
            or value['version']!=version or type(value['module']) is not str or value['module'] not in CLASSES
            or value['source_sha256']!=source_sha256 or not _hash(value['source_sha256']) or not _hash(value['code_sha256'])
            or any(value[k] is not False for k in FLAGS) or type(value['classes']) is not dict
            or set(value['classes'])!=set(CLASSES[value['module']])):
        raise ValueError('SGLANG_CODE_SCHEMA_RECORD_INVALID')
    for row in value['classes'].values():
        if (type(row) is not dict or set(row)!={'class_available','field_metadata_available','field_metadata_kind',
                'roots','extra_config_mode','custom_init'}
                or type(row['class_available']) is not bool or type(row['field_metadata_available']) is not bool
                or type(row['roots']) is not dict or set(row['roots'])!=set(ROOTS)
                or type(row['field_metadata_kind']) is not str or row['field_metadata_kind'] not in {'unknown','pydantic_fields','dataclass_fields','local_annotations'}
                or type(row['extra_config_mode']) is not str or row['extra_config_mode'] not in {'unknown','unspecified','allow','ignore','forbid'}
                or row['custom_init'] is not None and type(row['custom_init']) is not bool
                or (any(type(v) is not bool for v in row['roots'].values()) if row['field_metadata_available'] else
                    any(v is not None for v in row['roots'].values()))
                or row['field_metadata_available']!=(row['field_metadata_kind']!='unknown')
                or not row['class_available'] and (row['field_metadata_available'] or row['extra_config_mode']!='unknown'
                    or row['custom_init'] is not None)):
            raise ValueError('SGLANG_CODE_SCHEMA_CLASS_INVALID')
    return value


def review_code_request_schemas(projection,*,version):
    """Same sealed session/process metadata only; never an NA/source issuer."""
    from guard.models import canonical_json,sha256_hex
    from .sglang_reuse_a_input_sources import release
    from .sglang_reuse_a_recording_context import _context
    if (type(projection) is not dict or projection.get('schema')!='guard-sglang-owned-a-input-capture-projection/1'
            or projection.get('slot')!='sup08' or type(projection.get('recordings')) is not list):
        raise ValueError('SGLANG_CODE_SCHEMA_PROJECTION_INVALID')
    sources=release(version)['sources'];records=[]
    for recording in projection['recordings']:
        summary=recording.get('summary') if type(recording) is dict else None
        if type(summary) is not dict or not _context(summary.get('context')):
            raise ValueError('SGLANG_CODE_SCHEMA_CONTEXT_INVALID')
        rows=summary.get('code_request_schemas',[])
        if type(rows) is not list or len(rows)>32:raise ValueError('SGLANG_CODE_SCHEMA_SET_INVALID')
        for row in rows:
            module=row.get('module') if type(row) is dict else None
            if type(module) is not str or module not in CLASSES:raise ValueError('SGLANG_CODE_SCHEMA_MODULE_INVALID')
            pin=sources[module.replace('.','/')+'.py']
            validate_code_request_schema(row,version=version,source_sha256=pin['sha256'])
            records.append(dict(context=summary['context'],record_sha256=sha256_hex(canonical_json(row)),record=row))
    return dict(schema='guard-sglang-code-request-schema-review/1',version=version,records=records,
        schema_metadata_observed=bool(records),selected_policy_applicability_inferred=False,
        native_route_applicability_resolved=False,code_selector_semantics_verified=False,
        producer_authenticated=False,whole_scope_complete=False)
