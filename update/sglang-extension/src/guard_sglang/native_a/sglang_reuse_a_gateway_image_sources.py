"""Explicit fixed-image raw source catalog, separate from legacy LF candidate."""
import json,hashlib
from pathlib import Path

IMAGE_REFERENCE='docker.io/library/serving-gateway@sha256:fb20705b05ec83218682d1256f6d126435a90992d8fe53ca50458dfee2bfa33f'
IMAGE_CATALOG_SHA256='4bed887c1165e3bf2450da48d71ffc5fb9e3d3758b60ab5d97abebc50528d0de'
VERSIONS=frozenset({'0.5.22','0.5.23'})


def checked_image_sources(gateway_image,version,*,read):
    """No normalization, image alias, unknown-image fallback or live grant."""
    if (type(gateway_image) is not str or gateway_image!=IMAGE_REFERENCE
            or type(version) is not str or version not in VERSIONS):
        raise ValueError('SGLANG_FIELD_GATEWAY_IMAGE_SELECTION_INVALID')
    if not callable(read):raise ValueError('SGLANG_FIELD_GATEWAY_CATALOG_READER_REQUIRED')
    raw=read(Path(__file__).with_name('assets')/'sglang_reuse_a_strict_gateway_fb20705b_sources.json',IMAGE_CATALOG_SHA256)
    if (type(raw) is not bytes or not 0<len(raw)<=65536 or hashlib.sha256(raw).hexdigest()!=IMAGE_CATALOG_SHA256):
        raise ValueError('SGLANG_FIELD_GATEWAY_IMAGE_CATALOG_INVALID')
    value=json.loads(raw)
    if (value.get('schema')!='guard-sglang-owned-strict-gateway-source-candidates/1'
            or value.get('image')!=gateway_image or value.get('engine')!='sglang'
            or value.get('engine_versions')!=['0.5.22','0.5.23']
            or value.get('byte_comparison')!='raw_bytes_only' or value.get('qualified_installed_source') is not False):
        raise ValueError('SGLANG_FIELD_GATEWAY_IMAGE_CATALOG_INVALID')
    return value


def gateway_app_source_sha256(*,gateway_image=None,version=None,read=None):
    if gateway_image is None:
        if version is not None and (type(version) is not str or version not in VERSIONS):
            raise ValueError('SGLANG_FIELD_GATEWAY_IMAGE_SELECTION_INVALID')
        return 'a62e91442f15e0a577a12f7bbe55dbf9f998ef2f1a6931f1cad59809f5f33555'
    selected=checked_image_sources(gateway_image,version,read=read)
    rows=[r for r in selected['sources'] if r['path']=='serving_runtime/gateway/app.py']
    if len(rows)!=1:raise ValueError('SGLANG_FIELD_GATEWAY_IMAGE_CATALOG_INVALID')
    return rows[0]['sha256']


def gateway_flow_source_sha256(*,gateway_image=None,version=None,read=None):
    if gateway_image is None:
        if version is not None and (type(version) is not str or version not in VERSIONS):
            raise ValueError('SGLANG_FIELD_GATEWAY_IMAGE_SELECTION_INVALID')
        return '1cf480a5fd5e501f153593921829d7da5253045fe867211a26303dd02f30d749'
    selected=checked_image_sources(gateway_image,version,read=read)
    rows=[r for r in selected['sources'] if r['path']=='serving_runtime/gateway/request_flow.py']
    if len(rows)!=1:raise ValueError('SGLANG_FIELD_GATEWAY_IMAGE_CATALOG_INVALID')
    return rows[0]['sha256']


def gateway_image_source_bundle():
    """Host-only addition to Main's existing protected owned_a asset bundle."""
    from guard.adapters.vllm_file_read_sensor import dependency
    root=Path(__file__).parent
    names=('sglang_reuse_a_gateway_image_sources.py','assets/sglang_reuse_a_strict_gateway_fb20705b_sources.json')
    assets={'owned_a/'+n:dependency(root/n,IMAGE_CATALOG_SHA256 if n.endswith('.json') else None) for n in names}
    return dict(assets=assets,asset_metadata={n:dict(sha256=hashlib.sha256(raw).hexdigest(),bytes=len(raw)) for n,raw in assets.items()},
        installed=False,producer_authenticated=False)
