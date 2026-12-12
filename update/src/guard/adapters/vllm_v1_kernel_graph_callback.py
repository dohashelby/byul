"""REQ-19·REQ-20 on the V1 model runner (2026-12-04 user decision, producer re-qualification).

The campaign engine runs the V1 runner (`VLLM_USE_V2_MODEL_RUNNER=0`); the existing
kernel-bounds and graph-replay observers wrap V2 modules only and are left unchanged.
This candidate observer wraps two points of the pinned `vllm.v1.worker.gpu_model_runner`
bytes (one row per release image, `assets/vllm_requal_observer_pins.json`):

- `GPUModelRunner._prepare_inputs` (REQ-19): before the call, the bounds the step will
  write (positions, query_start_loc, seq_lens) against the runner's buffer capacities and
  `max_num_tokens`; after it returns, the GPU buffers compared with an independent
  recomputation from the CPU arrays the step read, and the padding regions
  (`seq_lens` beyond the batch is zero, `query_start_loc` beyond the batch is the total).
  This recomputes the same inputs; it is not a hardware memory checker, and the slot
  mapping kernel (`block_table.py`, not collected yet), attention and sampler kernels are
  outside the declared points.
- `GPUModelRunner._model_forward` (REQ-20): the actual cudagraph runtime mode and padded
  token count of each forward, and whether the positions buffer the forward reads holds
  this step's values (keyed digest compared with the step's recomputation). On a graph
  replay its returned output object is kept as a weak token plus a keyed value digest.
- `GPUModelRunner._bookkeeping_sync` (REQ-20): the existing post-sample consumer. Its
  `hidden_states` argument is the same model output the graph replay returned, so this
  point records whether the previous replay output was consumed before the next replay,
  whether the consumer received that same object, and whether the value was still the
  replay's value. Without this point the replay output consumption order is unobserved.

Rules (critique A-6): nothing is synchronized while a CUDA graph is being captured
(`torch.cuda.is_current_stream_capturing()`), and only steps whose batch holds a tagged
case request synchronize at all. A tag is the session-keyed prompt digest of a fixed case
(`settings.v1_kernel_graph_tags`, computed at prepare time), so other checks' requests
on the same boot are not slowed. Any observer error becomes a gap row (incomplete), never
an engine exception. Values are kept only as counts, booleans and keyed digests.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
import sys
import threading

from . import vllm_cache_callback as cache
from .vllm_sampling_limits_callback import prompt_digest

RUNNER = 'vllm.v1.worker.gpu_model_runner'
PREPARE = 'GPUModelRunner._prepare_inputs'
FORWARD = 'GPUModelRunner._model_forward'
CONSUME = 'GPUModelRunner._bookkeeping_sync'
TARGETS = {RUNNER: (PREPARE, FORWARD, CONSUME)}
SCHEMA = 'guard-vllm-v1-kernel-graph-callback/1'
PROFILE = 'source-bound-v1-kernel-graph-callback-candidate-v1'
PINS = json.loads((Path(__file__).with_name('assets') / 'vllm_requal_observer_pins.json').read_bytes())
SOURCES = {RUNNER: tuple(row['sha256'] for row in PINS['modules'][RUNNER]['rows'])}
MAX_REQS = 1024
MAX_TOKENS = 1 << 16
MODES = frozenset({'NONE', 'PIECEWISE', 'FULL'})


def _ints(value, limit):
    """A small 1-D integer array (numpy or tensor) as a list, or None."""
    try:
        values = value.tolist() if hasattr(value, 'tolist') else list(value)
    except Exception:
        return None
    if type(values) is not list or len(values) > limit or any(type(v) is not int for v in values):
        return None
    return values


def _numel(tensor):
    try:
        return int(tensor.numel())
    except Exception:
        return None


def _gpu(buffer):
    """The device tensor of a vLLM CpuGpuBuffer (instance attribute only) or the tensor itself."""
    device = cache.base.attrs(buffer).get('gpu')
    return device if device is not None else buffer


def capturing():
    """True while a CUDA graph is being captured, or when that cannot be told (then no sync)."""
    torch = sys.modules.get('torch')
    if torch is None:
        return False
    try:
        return bool(torch.cuda.is_available() and torch.cuda.is_current_stream_capturing())
    except Exception:
        return True


def synchronize(tensor):
    """Wait for the work queued on the tensor's device stream. A CPU tensor is complete."""
    try:
        device = getattr(tensor, 'device', None)
        if getattr(device, 'type', None) != 'cuda':
            return True
        sys.modules['torch'].cuda.current_stream(device).synchronize()
        return True
    except Exception:
        return False


def _host(tensor, start, end):
    try:
        values = tensor[start:end].detach().cpu().tolist()
    except Exception:
        return None
    return values if type(values) is list and all(type(v) is int for v in values) else None


def _mode_name(value):
    name = getattr(value, 'name', None)
    return name if type(name) is str and name in MODES else None


class V1KernelGraphObserver(cache.CacheCallbackObserver):
    targets = TARGETS
    sources = SOURCES
    schema = SCHEMA
    profile = PROFILE
    tags = frozenset()

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._pending = {}
        self._forward_contexts = {}
        self._pending_output = {}
        self.last_step = None
        self.steps = 0

    def keyed(self, values):
        return hmac.new(self.secret, b'v1:' + repr(values).encode(), hashlib.sha256).hexdigest() \
            if values is not None else None

    # ------------------------------------------------------------ REQ-19 plan
    def _tagged(self, receiver, batch, num_reqs):
        ids = batch.get('_req_ids')
        requests = cache.base.attrs(receiver).get('requests')
        if type(ids) is not list or type(requests) is not dict or len(ids) < num_reqs:
            return None
        found = []
        for req in ids[:num_reqs]:
            digest = prompt_digest(self.secret, cache.base.attrs(requests.get(req)).get('prompt_token_ids'))
            if digest is not None and digest in self.tags:
                found.append(digest)
        return sorted(set(found))

    def _plan(self, receiver, args, kwargs):
        fields = cache.base.attrs(receiver)
        batch = cache.base.attrs(fields.get('input_batch'))
        mapping = batch.get('req_id_to_index')
        num_reqs = len(mapping) if type(mapping) is dict and len(mapping) <= MAX_REQS else None
        if num_reqs is None:
            return None, None
        tagged = self._tagged(receiver, batch, num_reqs)
        if not tagged:
            return {'tagged': False}, None
        scheduled = _ints(args[2] if len(args) > 2 else kwargs.get('num_scheduled_tokens'), MAX_REQS)
        computed_cpu = batch.get('num_computed_tokens_cpu')
        computed = _ints(computed_cpu[:num_reqs], MAX_REQS) if computed_cpu is not None else None
        positions = fields.get('positions'); seq_lens = fields.get('seq_lens')
        start_loc = _gpu(fields.get('query_start_loc'))
        capacity = {'positions': _numel(positions), 'seq_lens': _numel(seq_lens), 'query_start_loc': _numel(start_loc),
                    'max_num_tokens': cache._uint(fields.get('max_num_tokens')),
                    'max_num_reqs': cache._uint(fields.get('max_num_reqs'))}
        if scheduled is None or computed is None or len(scheduled) != num_reqs or None in capacity.values():
            return {'tagged': True, 'request_tags': tagged, 'plan_available': False}, None
        total = sum(scheduled); cumulative = [0]
        for count in scheduled:
            cumulative.append(cumulative[-1] + count)
        reference = {'positions': [c + k for c, n in zip(computed, scheduled) for k in range(n)],
                     'seq_lens': [c + n for c, n in zip(computed, scheduled)], 'query_start_loc': cumulative,
                     'total': total, 'num_reqs': num_reqs, 'tensors': (positions, seq_lens, start_loc)}
        public = {'tagged': True, 'request_tags': tagged, 'plan_available': True, 'num_reqs': num_reqs,
                  'total_tokens': total, 'capacity': capacity,
                  'uses_mrope': fields.get('uses_mrope') is True,
                  # Write ranges of this step against the buffers it writes.
                  'range_ok': {'positions': total <= capacity['positions'],
                               'query_start_loc': num_reqs + 1 <= capacity['query_start_loc'],
                               'seq_lens': num_reqs <= capacity['seq_lens'],
                               'max_num_tokens': total <= capacity['max_num_tokens'],
                               'max_num_reqs': num_reqs <= capacity['max_num_reqs']}}
        return public, reference

    def _check(self, reference):
        positions, seq_lens, start_loc = reference['tensors']
        if capturing():
            return {'capturing': True, 'gpu_completion': None}
        if not synchronize(seq_lens):
            return {'capturing': False, 'gpu_completion': False}
        total, num_reqs = reference['total'], reference['num_reqs']
        lens = _host(seq_lens, 0, _numel(seq_lens))
        starts = _host(start_loc, 0, _numel(start_loc))
        written = _host(positions, 0, total)
        result = {'capturing': False, 'gpu_completion': True,
                  'seq_lens_match': None if lens is None else lens[:num_reqs] == reference['seq_lens'],
                  'seq_lens_padding_zero': None if lens is None else all(v == 0 for v in lens[num_reqs:]),
                  'query_start_loc_match': None if starts is None else starts[:num_reqs + 1] == reference['query_start_loc'],
                  'query_start_loc_padding_ok': None if starts is None else all(v == total for v in starts[num_reqs + 1:]),
                  'positions_match': None if written is None else written == reference['positions'],
                  'positions_sha256': self.keyed(written)}
        return result

    # ------------------------------------------------------------ REQ-20 forward
    def _output_digest(self, value):
        """Keyed digest of a returned/consumed tensor; None when values are unavailable."""
        try:
            if hasattr(value, 'detach'):
                value = value.detach()
            if hasattr(value, 'cpu'):
                value = value.cpu()
            if hasattr(value, 'numpy'):
                raw = value.numpy().tobytes()
            elif hasattr(value, 'tolist'):
                raw = repr(value.tolist()).encode()
            else:
                return None
            return hmac.new(self.secret, b'v1-output:' + raw, hashlib.sha256).hexdigest()
        except Exception:
            return None

    @staticmethod
    def _output_tensor(value):
        """The tensor a graph replay returns; a tuple is auxiliary outputs with the first as model output."""
        if type(value) in (tuple, list) and value:
            return value[0]
        return value

    def _pending_output_for(self, key):
        return self._pending_output.get(key)

    def _forward(self, args, kwargs):
        step = self.last_step
        key = threading.get_ident()
        context = sys.modules.get('vllm.forward_context')
        try:
            forward = cache.base.attrs(context.get_forward_context()) if context is not None else {}
        except Exception:
            forward = {}
        descriptor = cache.base.attrs(forward.get('batch_descriptor'))
        pending = self._pending_output_for(key)
        row = {'tagged': bool(step and step.get('tagged')),
               'cudagraph_mode': _mode_name(forward.get('cudagraph_runtime_mode')),
               'padded_tokens': cache._uint(descriptor.get('num_tokens')), 'capturing': capturing(),
               'pending_output_unconsumed': None}
        if not row['tagged'] or row['capturing']:
            return row
        # A new graph replay while the previous replay output is still unconsumed
        # is the pack's own overwrite-order condition.
        row['pending_output_unconsumed'] = bool(pending is not None and pending.get('consumed') is False)
        positions = args[2] if len(args) > 2 else kwargs.get('positions')
        if not synchronize(positions):
            return {**row, 'gpu_completion': False}
        read = _host(positions, 0, step['total'])
        row.update(gpu_completion=True, actual_tokens=step['total'],
                   input_refresh=None if read is None or step.get('positions_sha256') is None
                   else self.keyed(read) == step['positions_sha256'],
                   step_sequence=step['sequence'])
        self._forward_contexts[key] = {'tagged': True, 'step_sequence': step['sequence'],
                                       'cudagraph_mode': row['cudagraph_mode'], 'capturing': False}
        return row

    def _forward_return(self, result):
        """The replay output object and its keyed value, recorded after the forward returned."""
        key = threading.get_ident()
        call = self._forward_contexts.pop(key, None)
        if call is None:
            return {}
        output = self._output_tensor(result)
        row = {'tagged': call['tagged'], 'step_sequence': call['step_sequence'],
               'cudagraph_mode': call['cudagraph_mode'], 'capturing': call['capturing']}
        if output is None or call['cudagraph_mode'] not in MODES or call['cudagraph_mode'] == 'NONE':
            return row
        digest = self._output_digest(output) if synchronize(output) else None
        token = self.token(output)
        row.update(gpu_completion=digest is not None, output_object_sha256=token, output_sha256=digest)
        if digest is not None and token is not None:
            prior = self._pending_output_for(key)
            self._pending_output[key] = {'object_token': token, 'object': output, 'sha256': digest,
                                         'step_sequence': call['step_sequence'], 'consumed': False,
                                         'replaced_unconsumed': bool(prior is not None
                                                                     and prior.get('consumed') is False)}
        return row

    def _consume(self, args, kwargs):
        """The existing post-sample consumer: order, object identity and value at consumption."""
        key = threading.get_ident()
        pending = self._pending_output_for(key)
        hidden = args[4] if len(args) > 4 else kwargs.get('hidden_states')
        if (pending is None or self.last_step is None
                or self.last_step.get('sequence') != pending['step_sequence']):
            return {'tagged': False}
        same_object = hidden is pending['object'] or (hidden is not None and id(hidden) == id(pending['object']))
        row = {'tagged': True, 'step_sequence': pending['step_sequence'],
               'output_object_sha256': pending['object_token'],
               'consumer_object_sha256': self.token(hidden),
               'output_object_match': same_object,
               'replay_before_output_consumed': pending.get('replaced_unconsumed') is True,
               'consumed_step_sequence': None, 'output_intact': None}
        if pending.get('consumed') is True:
            row['duplicate_consumption'] = True
            return row
        if not synchronize(hidden):
            return row
        digest = self._output_digest(hidden)
        row.update(consumed_step_sequence=pending['step_sequence'],
                   output_intact=None if digest is None else digest == pending['sha256'])
        pending['consumed'] = True
        if digest is None:
            self.gaps.add('V1_KERNEL_GRAPH_OUTPUT_VALUE_UNAVAILABLE')
        return row

    # ------------------------------------------------------------ dispatch
    def _terminal(self):
        """True inside this observer's own call frame: the base wrapper takes terminal snapshots there."""
        frame = cache._ACTIVE.get()
        return bool(frame and frame['observer'] is self and frame['pid'] == self.pid
                    and frame['thread'] == threading.get_ident())

    def _snapshot(self, point, args, kwargs, result=None, returned=False):
        receiver = args[0] if args else None
        key = (threading.get_ident(), id(receiver), point)
        terminal = self._terminal()
        if point == PREPARE:
            if terminal:
                # RETURN, or RAISE when `returned` is False. A missing plan is a gap, not a check.
                public, reference = self._pending.pop(key, (None, None))
                if not returned or reference is None:
                    self.last_step = None
                    return {'tagged': public.get('tagged') if public else None}
                checked = self._check(reference)
                with self.lock:
                    self.steps += 1
                    self.last_step = {'tagged': True, 'total': reference['total'], 'sequence': self.steps,
                                      'positions_sha256': checked.get('positions_sha256')
                                      if checked.get('positions_match') is True else None}
                return {'tagged': True, 'step_sequence': self.steps, **checked}
            # A stale plan of an earlier call whose terminal was not observed is replaced here.
            public, reference = self._plan(receiver, args, kwargs)
            if public is None or (public.get('tagged') and reference is None):
                self.gaps.add('V1_KERNEL_GRAPH_PLAN_UNAVAILABLE')
            self._pending[key] = (public, reference)
            return {'plan': public}
        if point == FORWARD:
            if terminal:
                return self._forward_return(result)
            row = self._forward(args, kwargs)
            if row['cudagraph_mode'] is None:
                self.gaps.add('V1_KERNEL_GRAPH_MODE_UNAVAILABLE')
            return row
        if point == CONSUME:
            if terminal:
                return {}
            return self._consume(args, kwargs)
        return {}
