"""Producer identities of the 2026-12-04 re-qualification track (REQ-10, REQ-19·REQ-20).

Each identity hashes the exact bytes of its engine-side observer, the shared wrap base,
its pin asset, this file and its consumer (the join or projection that turns the rows
into check facts). No registration is implied: the stock path admits a producer only
through a reviewed row in `adapters/assets/stock_producer_registrations.json`
(`executors.stock_producer_registration`).
"""
from __future__ import annotations

from hashlib import sha256
from pathlib import Path

SAMPLING_LIMITS_PRODUCER_NAME = 'guard-engine-callback-vllm-sampling-limits'
SAMPLING_LIMITS_PRODUCER_VERSION = '1'
V1_KERNEL_GRAPH_PRODUCER_NAME = 'guard-engine-callback-vllm-v1-kernel-graph'
V1_KERNEL_GRAPH_PRODUCER_VERSION = '1'
_ROOT = Path(__file__).resolve().parents[1]
_COMMON = ('adapters/vllm_cache_callback.py', 'adapters/assets/vllm_requal_observer_pins.json',
           'collectors/requal_producers.py')
SAMPLING_LIMITS_SOURCES = (*_COMMON, 'adapters/vllm_sampling_limits_callback.py',
                           'adapters/vllm_consumption_callback.py', 'executors/sampling_limits_join.py')
V1_KERNEL_GRAPH_SOURCES = (*_COMMON, 'adapters/vllm_sampling_limits_callback.py',
                           'adapters/vllm_v1_kernel_graph_callback.py', 'executors/engine_callback_v1_projection.py')


def source_digest(paths):
    """SHA-256 over (relative path, bytes) pairs in sorted order."""
    digest = sha256()
    for name in sorted(paths):
        digest.update(name.encode() + b'\0' + (_ROOT / name).read_bytes() + b'\0')
    return digest.hexdigest()


def sampling_limits_producer():
    return {'name': SAMPLING_LIMITS_PRODUCER_NAME, 'version': SAMPLING_LIMITS_PRODUCER_VERSION,
            'source_sha256': source_digest(SAMPLING_LIMITS_SOURCES)}


def v1_kernel_graph_producer():
    return {'name': V1_KERNEL_GRAPH_PRODUCER_NAME, 'version': V1_KERNEL_GRAPH_PRODUCER_VERSION,
            'source_sha256': source_digest(V1_KERNEL_GRAPH_SOURCES)}
