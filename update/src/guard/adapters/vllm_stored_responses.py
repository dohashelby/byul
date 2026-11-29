"""Reviewed 0.31 Responses shapes; fingerprints never prove an actual owner."""
from guard.models import canonical_json,sha256_hex

REVIEWED_SOURCES={
 'api_router':'cffe4bb3cd4cfa2bfd71039c0125b68ad730f1d302a37e128f1055a335c503a3',
 'serving':'c701580373b32b57e2da6091ec3c242bbae0439974b5af088ba93cc588aaf3c8',
 'protocol':'5fa24e326726dd3e73b15314921f99dca2bf2f587e0bb2b1b286b525ed218460'}

# Exact installed OCI files for the passive receipt consumer. The legacy lab path
# retains its existing source contract. These pins identify sources, never an owner.
_RECEIPT_SOURCES = {
    ('0.30.0', '5f5e535216848d0c52159c8c13a0af04be5f6fe1a84e79914300610796f76d40'): {
        'api_router': 'f3e1755deee0613f8254e01c57df55676c2f53bab234485044743ea09029ba5a',
        'serving': 'dc720ca7038f73581f5576b0c5c56e086167fea3323f29f2d76bbacdb5b5b6db',
        'protocol': '95608b698c923f92e8494a98d4db92ca1fdbdde11b4aad4181c8e6eabb36585e',
    },
    ('0.31.0', 'a4a4c0437bf7240089da5f08aa370c4aee17ae5290f7a3b468825ee26c4c3a6b'): REVIEWED_SOURCES,
}


def reviewed_receipt_sources(env):
    image_digest = env.engine.image_digest
    if type(image_digest) is not str:
        raise ValueError('STORED_RESPONSE_RECEIPT_IMAGE_UNQUALIFIED')
    image = image_digest.removeprefix('docker.io/')
    repository, marker, digest = image.partition('@sha256:')
    sources = _RECEIPT_SOURCES.get((env.engine.version, digest))
    if env.engine.name != 'vllm' or repository != 'vllm/vllm-openai' or not marker or sources is None:
        raise ValueError('STORED_RESPONSE_RECEIPT_IMAGE_UNQUALIFIED')
    return dict(sources)


STATUSES=frozenset({'queued','in_progress','completed','cancelled','failed','incomplete'})


def creation_body(model,object_id,*,background=False,previous=None,overwrite=False):
    value={'model':model,'input':'goodbye' if overwrite=='cross' else 'hello','max_output_tokens':1,'temperature':0,
        'stream':False,'store':previous is None,'background':background,'request_id':object_id,
        'metadata':{'guard_probe':'owned-cross-overwrite' if overwrite=='cross' else 'owned-self-overwrite' if overwrite=='owner' else 'owned-original'}}
    if previous is not None:value['previous_response_id']=previous
    return value


def response_projection(value,*,expected_id,api_model,previous=None):
    valid=(type(value) is dict and value.get('id')==expected_id and value.get('object')=='response'
        and value.get('model')==api_model and type(value.get('status')) is str and value['status'] in STATUSES
        and type(value.get('output')) is list and len(value['output'])<=16)
    metadata=value.get('metadata') if type(value) is dict else None
    marker=metadata.get('guard_probe') if type(metadata) is dict else None
    return {'object_shape_verified':valid,'object_id_matches':type(value) is dict and value.get('id')==expected_id,
        'probe_marker':marker if valid and type(marker) is str and marker in {'owned-original','owned-self-overwrite','owned-cross-overwrite'} else None,
        'status':value['status'] if valid else None,
        'content_sha256':sha256_hex(canonical_json({'output':value['output'],'metadata':value.get('metadata')})) if valid else None,
        'previous_id_matches':(type(value) is dict and value.get('previous_response_id')==previous) if previous is not None else None,
        'object_owner_verified':False,'store_effect_verified':False}
