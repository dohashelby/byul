"""Normal decode runner source preflight using the existing stdlib reader.

No graph backend receipt, source whitelist, observer or engine behavior is
changed. Fixed tag candidates must still match the actual installed image.
Input-copy calls, output consumption and device completion are separate facts.
"""
from copy import deepcopy
from importlib.resources import files
import json
from guard.models import sha256_hex
from .inventory import _source_subset_contract

CATALOG_SHA256='0bba14217218bf10fe5cf91113474398f559b5b6a2b61d600f5d8c1501ef254d'


def graph_runner_source_inventory_contract(version):
    raw=files(__package__).joinpath('assets','sglang_graph_runner_sources_v1.json').read_bytes()
    if sha256_hex(raw)!=CATALOG_SHA256:raise ValueError('SGLANG_GRAPH_RUNNER_CATALOG_CHANGED')
    catalog=json.loads(raw)
    rows=[r for r in catalog['releases'] if type(version) is str and r['version']==version]
    if catalog['schema']!='guard-sglang-normal-graph-runner-source-candidates/1' or len(rows)!=1:
        raise ValueError('SGLANG_GRAPH_RUNNER_VERSION_UNSUPPORTED')
    selected=rows[0]
    expected={path:{k:entry[k] for k in ('size','sha256')} for path,entry in selected['sources'].items()}
    recipe=_source_subset_contract(version,expected,'normal_decode_graph_runner_sources')
    if recipe['source_profile']['source_commit']!=selected['source_commit']:
        raise ValueError('SGLANG_GRAPH_RUNNER_SOURCE_COMMIT_CHANGED')
    recipe.update(schema='guard-sglang-normal-graph-runner-inventory/1',version=version,
        catalog_sha256=CATALOG_SHA256,source_status=selected['source_status'],
        normal_replay_path_points=['DecodeCudaGraphRunner.load_batch','CudaGraphBufferRegistry.fill_from',
            *(['DecodeCudaGraphRunner._copy_replay_inputs'] if 'DecodeCudaGraphRunner._copy_replay_inputs' in selected['points'] else []),
            'DecodeCudaGraphRunner.execute','DecodeCudaGraphRunner._process_output_after_replay'],
        candidate_point_sources=deepcopy(selected['points']),
        required_call_time='Existing selected-container read-only pre-engine source inventory; then before/after actual same worker collection.',
        backend_replay_does_not_refresh_inputs=True,
        source_inventory_is_not_actual_call_or_approval=True,
        actual_current_input_copy_dispatch_verified=False,actual_output_consumption_verified=False,
        actual_device_completion_verified=False,observer_installed=False,whole_check_verified=False)
    return recipe
