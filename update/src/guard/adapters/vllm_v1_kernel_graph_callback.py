"""REQ-19·REQ-20 on the V1 model runner (2026-12-04 user decision, producer re-qualification).

The campaign engine runs the V1 runner (`VLLM_USE_V2_MODEL_RUNNER=0`); the existing
kernel-bounds and graph-replay observers wrap V2 modules only and are left unchanged.
This candidate observer wraps four points of the pinned `vllm.v1.worker.gpu_model_runner`
bytes (one row per release image, `assets/vllm_requal_observer_pins.json`):

- `GPUModelRunner._prepare_inputs` (REQ-19): before the call, the bounds the step will
  write (positions, query_start_loc, seq_lens) against the runner's buffer capacities and
  `max_num_tokens`; after it returns, the GPU buffers compared with an independent
  recomputation from the CPU arrays the step read, and the padding regions
  (`seq_lens` beyond the batch is zero, `query_start_loc` beyond the batch is the total).
  This recomputes the same inputs; it is not a hardware memory checker, and the slot
  mapping kernel (`block_table.py`, pinned but not wrapped), attention and sampler kernels are
  outside the declared points.
- `GPUModelRunner._model_forward` (REQ-20): the actual cudagraph runtime mode and padded
  token count of each forward, and whether the positions buffer the forward reads holds
  this step's values (keyed digest compared with the step's recomputation).
  A model using M-RoPE (`uses_mrope`) makes the forward read the 2-D buffer
  `self.mrope_positions.gpu[:, :num_input_tokens]` instead (gpu_model_runner.py 0.30.0
  line 3626, 0.31.0 line 3604). `_prepare_inputs` writes its first `total` columns row by row
  (0.30.0 lines 2229-2242, 0.31.0 lines 2209-2222). For such a step the `_prepare_inputs`
  RETURN takes a keyed digest of `mrope_positions.gpu[:, :total]`, and the forward compares the
  same 2-D slice of the tensor it receives. That shows only that the forward read the buffer
  this step's preparation left. M-RoPE values are not recomputed: their correctness stays
  outside the declared points. When multimodal pruning is enabled, `_preprocess` may legitimately
  rewrite that buffer between the two points (0.31.0 lines 3264-3288), so then the comparison is
  left unobserved (None), not judged.
- `GPUModelRunner._capture_cudagraphs` (REQ-20 capture rule): CUDA graph capture enters
  `torch.cuda.graph` inside `CUDAGraphWrapper.__call__` (`vllm/compilation/cuda_graph.py`)
  through `_capture_cudagraphs` -> `_warmup_and_capture` -> `_dummy_run`, which calls
  `self.model(...)` directly. So neither wrapped point above ever runs inside a capture, and their
  `capturing()` checks cannot see one. This point records, without reading any tensor or
  synchronizing, a capture window per capture loop. Its only caller is `capture_model`, once per
  `(runtime_mode, batch_descriptors)` of `cudagraph_dispatcher.get_capture_descs()` inside
  `graph_capture(...)` (0.30.0 line 6896, 0.31.0 line 6821). CALL carries the declared mode
  (`compilation_config.cudagraph_mode`), the actual runtime mode argument and the descriptor count.
  RETURN carries the same, whether the call returned normally with None, and how many snapshots of
  the step points and how many observer synchronize calls happened while the window was open. In the
  pinned span the method asserts a runtime mode other than NONE and returns before the capture loop
  only when the descriptor list is empty, so a normal RETURN with a PIECEWISE or FULL runtime mode and
  at least one descriptor passed through `_warmup_and_capture` for every descriptor.
  `capture_model` itself is not wrapped: in the release images its class slot holds the
  `@instrument` tracing wrapper (`vllm.tracing.otel.instrument_otel.<locals>.sync_wrapper` when
  OpenTelemetry is importable), not the module's own function, so the module install would be refused
  as a whole. `profile_cudagraph_memory` calls `_warmup_and_capture` directly for its memory estimate
  (0.30.0 line 6748, 0.31.0 line 6673), and encoder graphs are captured by the encoder manager; both
  are outside this window and this point does not cover them.
- `GPUModelRunner._bookkeeping_sync` (REQ-20 graph output consumption, 2026-12-07 user decision):
  in both pinned images `execute_model` takes `hidden_states = model_output` from the
  `_model_forward` return (0.30.0 line 4477, 0.31.0 line 4441), gathers
  `sample_hidden_states = hidden_states[logits_indices]` and calls `compute_logits` on it
  (0.30.0 lines 4497-4498, 0.31.0 lines 4461-4462; `logits_indices` is the first item
  `_prepare_inputs` returns, 0.30.0 line 4268, 0.31.0 line 4230) and stores both in
  `execute_model_state`. `sample_tokens` then runs `self._sample(logits, ...)` and passes the
  same `hidden_states` to `self._bookkeeping_sync(scheduler_output, sampler_output, logits,
  hidden_states, ...)` positionally (0.30.0 lines 4602/4739, 0.31.0 lines 4566/4703).
  For a tagged step the `_prepare_inputs` RETURN keeps `logits_indices` (host copy, never emitted),
  the `_model_forward` RETURN takes a keyed digest of the returned tensor's rows at those indices
  (the rows the logits gather reads) and its object token, and the `_bookkeeping_sync` CALL,
  after the sampler of the same step, compares: same tensor object, no `_model_forward` call in
  between, and the same keyed digest of the same rows after a synchronize. Together they show the
  replay output was still this step's when its logits gather and sampler finished, before any
  later replay. The step's own consumer chain between the two points (gather, compute_logits,
  sampler) is the pinned code, not re-executed or recomputed here. A digest difference is left as
  missing evidence (the gather was queued before it), never a violation. Rows the observer does not
  digest (prompt logprobs over `hidden_states[:num_scheduled_tokens]` inside `_bookkeeping_sync`,
  drafter inputs, EAGLE-3 auxiliary outputs) stay outside the declared points.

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
CAPTURE = 'GPUModelRunner._capture_cudagraphs'
CONSUME = 'GPUModelRunner._bookkeeping_sync'
TARGETS = {RUNNER: (PREPARE, FORWARD, CAPTURE, CONSUME)}
SCHEMA = 'guard-vllm-v1-kernel-graph-callback/1'
PROFILE = 'source-bound-v1-kernel-graph-callback-candidate-v1'
PINS = json.loads((Path(__file__).with_name('assets') / 'vllm_requal_observer_pins.json').read_bytes())
SOURCES = {RUNNER: tuple(row['sha256'] for row in PINS['modules'][RUNNER]['rows'])}
MAX_REQS = 1024
MAX_TOKENS = 1 << 16
MODES = frozenset({'NONE', 'PIECEWISE', 'FULL'})
# `CompilationConfig.cudagraph_mode` names a capture may be configured with.
CAPTURE_MODES = frozenset({'NONE', 'PIECEWISE', 'FULL', 'FULL_DECODE_ONLY', 'FULL_AND_PIECEWISE'})
# Runtime modes a `_capture_cudagraphs` loop captures with (the pinned method asserts not NONE).
CAPTURE_RUNTIME_MODES = frozenset({'PIECEWISE', 'FULL'})
# Upper bound of batch descriptors one capture loop is counted for.
MAX_CAPTURE_DESCRIPTORS = 1 << 16
# M-RoPE buffer rows (`mrope_num_dims`, 3 for Qwen2-VL-style models).
MAX_MROPE_DIMS = 8
# Upper bound of values in the digested forward output rows (rows at `logits_indices` x hidden size).
MAX_OUTPUT_VALUES = 1 << 22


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


def _host(tensor, start, end, *, rows=False):
    """A host copy of [start:end) of a 1-D tensor, or with `rows` of the last axis of a 2-D tensor
    (every row, columns [start:end)). None unless every value is an int (and, for rows, every row
    has exactly end - start columns)."""
    try:
        values = (tensor[:, start:end] if rows else tensor[start:end]).detach().cpu().tolist()
    except Exception:
        return None
    if type(values) is not list:
        return None
    if not rows:
        return values if all(type(v) is int for v in values) else None
    width = end - start
    if not 1 <= len(values) <= MAX_MROPE_DIMS or any(
            type(row) is not list or len(row) != width or any(type(v) is not int for v in row) for row in values):
        return None
    return values


def _output_rows(tensor, indices):
    """(dtype name, host rows) of `tensor[indices]`, the same row gather `execute_model` gives
    `compute_logits`, or None. Every row must be a list of the same width of numbers (bool excluded),
    and the gathered rows must not exceed MAX_OUTPUT_VALUES values."""
    if type(indices) is not list or not indices:
        return None
    try:
        rows = tensor[indices]
        count = _numel(rows)
        if count is None or count > MAX_OUTPUT_VALUES:
            return None
        values = rows.detach().cpu().tolist()
        dtype = str(getattr(rows, 'dtype', ''))
    except Exception:
        return None
    if type(values) is not list or len(values) != len(indices):
        return None
    width = len(values[0]) if type(values[0]) is list else None
    if not width or any(type(row) is not list or len(row) != width
                        or any(type(v) not in (int, float) for v in row) for row in values):
        return None
    return dtype, values


def _mode_name(value, names=MODES):
    name = getattr(value, 'name', None)
    return name if type(name) is str and name in names else None


def _capture_call(args, kwargs):
    """(runtime mode name, descriptor count) of a `_capture_cudagraphs(self, batch_descriptors,
    cudagraph_runtime_mode, profiler=None)` call; `capture_model` passes them by keyword. Only the
    list length and the enum name are read; each is None when it is not of the pinned shape."""
    mode = args[2] if len(args) > 2 else kwargs.get('cudagraph_runtime_mode')
    descriptors = args[1] if len(args) > 1 else kwargs.get('batch_descriptors')
    count = len(descriptors) if type(descriptors) is list and len(descriptors) <= MAX_CAPTURE_DESCRIPTORS else None
    return _mode_name(mode), count


def capture_windows(events):
    """Capture-window facts of `CAPTURE` rows (REQ-20 capture rule), from qualified CALL/RETURN pairs.

    `ran`: windows (one per `_capture_cudagraphs` loop) that returned normally after capturing at least
    one descriptor with a PIECEWISE or FULL runtime mode, under a declared mode other than NONE. `synced`:
    those with an observer synchronize call inside the window. `unmeasured`: those whose window counters
    are missing, plus every qualified CALL or RETURN without its qualified partner (a window that may have
    run but cannot be measured). Rows of the step points inside a window are counted separately
    (`observer_rows`); the step points (`_prepare_inputs`, `_model_forward`, `_bookkeeping_sync`) are not
    called by the pinned capture path.
    """
    calls, terminals = {}, {}
    for event in events if type(events) is list else ():
        if type(event) is not dict or event.get('schema') != SCHEMA or event.get('point') != CAPTURE:
            continue
        key = (event.get('process_sha256'), event.get('call_sha256'))
        fields = event.get('fields') if type(event.get('fields')) is dict else {}
        capture = fields.get('capture') if type(fields.get('capture')) is dict else {}
        if event.get('phase') == 'CALL' and event.get('entry_qualified_before') is True:
            calls[key] = capture
        elif event.get('phase') == 'RETURN' and event.get('entry_qualified_after') is True:
            terminals[key] = capture
    ran = synced = unmeasured = rows = 0
    # A qualified CALL without its qualified RETURN (raised, unqualified exit, or not closed) or the
    # reverse is a window whose counters cannot be read: unmeasured, never silently left out.
    unmeasured += len(set(calls) ^ set(terminals))
    for key, capture in terminals.items():
        if key not in calls or capture.get('captured') is not True \
                or capture.get('declared_mode') not in CAPTURE_MODES - {'NONE'} \
                or capture.get('runtime_mode') not in CAPTURE_RUNTIME_MODES:
            continue
        ran += 1
        syncs, inside = capture.get('syncs_in_window'), capture.get('observer_rows_in_window')
        if type(syncs) is not int or type(inside) is not int:
            unmeasured += 1
            continue
        synced += 1 if syncs > 0 else 0
        rows += inside
    return {'ran': ran, 'synced': synced, 'unmeasured': unmeasured, 'observer_rows': rows,
            'without_sync': ran > 0 and synced == 0 and unmeasured == 0}


class V1KernelGraphObserver(cache.CacheCallbackObserver):
    targets = TARGETS
    sources = SOURCES
    schema = SCHEMA
    profile = PROFILE
    tags = frozenset()

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._pending = {}
        self.last_step = None
        self.steps = 0
        # Capture-window counters: snapshots of the two step points and synchronize calls of this
        # observer, in any thread (a window is judged against all of them).
        self.step_rows = 0
        self.syncs = 0
        # Graph output consumption: every `_model_forward` CALL (tagged or not) and the pending output
        # of the last tagged forward, checked once by the next `_bookkeeping_sync` CALL.
        self.forward_calls = 0
        self._output = None

    def keyed(self, values):
        return hmac.new(self.secret, b'v1:' + repr(values).encode(), hashlib.sha256).hexdigest() \
            if values is not None else None

    def _synchronize(self, tensor):
        """Every synchronize this observer issues goes through here, so a capture window can count them."""
        with self.lock:
            self.syncs += 1
        return synchronize(tensor)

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
        mrope = fields.get('uses_mrope') is True
        reference = {'positions': [c + k for c, n in zip(computed, scheduled) for k in range(n)],
                     'seq_lens': [c + n for c, n in zip(computed, scheduled)], 'query_start_loc': cumulative,
                     'total': total, 'num_reqs': num_reqs, 'tensors': (positions, seq_lens, start_loc),
                     # M-RoPE: the 2-D device buffer the forward reads (`mrope_positions.gpu`), and whether
                     # `_preprocess` may rewrite it after this point (multimodal pruning).
                     'mrope': _gpu(fields.get('mrope_positions')) if mrope else None, 'uses_mrope': mrope,
                     'mrope_rewrite_possible': mrope and fields.get('is_multimodal_pruning_enabled') is not False}
        public = {'tagged': True, 'request_tags': tagged, 'plan_available': True, 'num_reqs': num_reqs,
                  'total_tokens': total, 'capacity': capacity,
                  'uses_mrope': mrope,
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
        if not self._synchronize(seq_lens):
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
        if reference.get('uses_mrope'):
            # The buffer this step left for the forward; no value claim (no M-RoPE recomputation).
            rows = None if reference['mrope'] is None else _host(reference['mrope'], 0, total, rows=True)
            result['mrope_positions_sha256'] = self.keyed(rows)
        return result

    # ------------------------------------------------------------ REQ-20 forward
    def _forward(self, args, kwargs):
        step = self.last_step
        context = sys.modules.get('vllm.forward_context')
        try:
            forward = cache.base.attrs(context.get_forward_context()) if context is not None else {}
        except Exception:
            forward = {}
        descriptor = cache.base.attrs(forward.get('batch_descriptor'))
        row = {'tagged': bool(step and step.get('tagged')), 'cudagraph_mode': _mode_name(forward.get('cudagraph_runtime_mode')),
               'padded_tokens': cache._uint(descriptor.get('num_tokens')), 'capturing': capturing()}
        if not row['tagged'] or row['capturing']:
            return row
        positions = args[2] if len(args) > 2 else kwargs.get('positions')
        if not self._synchronize(positions):
            return {**row, 'gpu_completion': False}
        mrope = step.get('uses_mrope') is True
        # The same slice the preparation digest covers: columns [0, total) of every M-RoPE row, or the
        # first `total` positions.
        read = _host(positions, 0, step['total'], rows=mrope)
        expected = step.get('input_sha256')
        row.update(gpu_completion=True, actual_tokens=step['total'],
                   input_refresh=None if read is None or expected is None else self.keyed(read) == expected,
                   step_sequence=step['sequence'])
        if mrope:
            row['input_buffer'] = 'mrope_positions'
        return row

    # ------------------------------------------------------------ REQ-20 output consumption
    def _forward_output(self, receiver, result, returned):
        """`_model_forward` RETURN of a tagged step: keyed digest of the returned rows at this step's
        `logits_indices` and the returned tensor's object token, kept for `_bookkeeping_sync`."""
        step = self.last_step
        with self.lock:
            self._output = None
            # Only the first forward return after a preparation stands for its step: a later one
            # (no `_prepare_inputs` between) must not re-arm the step's pending output with a fresh
            # forward count, which would hide a forward that ran before the step's consumption.
            repeated = bool(step) and step.get('output_armed') is True
            if step:
                step['output_armed'] = True
        if not (returned and step and step.get('tagged')):
            return {}
        if repeated:
            return {'tagged': True, 'step_sequence': step['sequence'], 'capturing': capturing(),
                    'repeated_forward': True, 'output_rows_sha256': None}
        row = {'tagged': True, 'step_sequence': step['sequence'], 'capturing': capturing()}
        indices = step.get('logits_indices')
        # EAGLE-3 returns (hidden_states, aux_hidden_states); only the plain tensor return is digested.
        if row['capturing'] or indices is None or type(result) in (tuple, list) \
                or cache.base.attrs(receiver).get('use_aux_hidden_state_outputs') is not False:
            return {**row, 'output_rows_sha256': None}
        if not self._synchronize(result):
            return {**row, 'gpu_completion': False, 'output_rows_sha256': None}
        rows = _output_rows(result, indices)
        digest = self.keyed(('forward_output_rows', *rows)) if rows is not None else None
        row.update(gpu_completion=True, output_rows=len(indices), output_rows_sha256=digest)
        token = self.token(result) if digest is not None else None
        if token is not None:
            with self.lock:
                self._output = {'sequence': step['sequence'], 'receiver': id(receiver), 'token': token,
                                'digest': digest, 'indices': indices, 'forward_calls': self.forward_calls}
        return row

    def _consume(self, receiver, args, kwargs):
        """`_bookkeeping_sync` CALL (after the step's sampler): the same tensor, no forward in between and
        the same keyed digest of the same rows. No value is kept, only booleans and the count."""
        with self.lock:
            pending, self._output = self._output, None
        if pending is None or pending['receiver'] != id(receiver):
            return {'tagged': False}
        row = {'tagged': True, 'step_sequence': pending['sequence'], 'capturing': capturing(),
               'forwards_between': self.forward_calls - pending['forward_calls']}
        if row['capturing']:
            return row
        hidden = args[4] if len(args) > 4 else kwargs.get('hidden_states')
        row['output_identity_same'] = hidden is not None and self.token(hidden) == pending['token']
        if not self._synchronize(hidden):
            return {**row, 'gpu_completion': False}
        rows = _output_rows(hidden, pending['indices'])
        row.update(gpu_completion=True, output_rows_unchanged=None if rows is None
                   else self.keyed(('forward_output_rows', *rows)) == pending['digest'])
        return row

    # ------------------------------------------------------------ capture window
    def _capture(self, receiver, key, terminal, args, kwargs, result, returned):
        config = cache.base.attrs(cache.base.attrs(receiver).get('compilation_config'))
        mode = _mode_name(config.get('cudagraph_mode'), CAPTURE_MODES)
        if mode is None:
            self.gaps.add('V1_KERNEL_GRAPH_CAPTURE_MODE_UNAVAILABLE')
        if not terminal:
            # No tensor read and no synchronization: only counters and the call's mode and count are kept.
            runtime, count = _capture_call(args, kwargs)
            if runtime is None or count is None:
                self.gaps.add('V1_KERNEL_GRAPH_CAPTURE_CALL_UNAVAILABLE')
            with self.lock:
                self._pending[key] = (self.step_rows, self.syncs, runtime, count)
            return {'capture': {'declared_mode': mode, 'runtime_mode': runtime, 'batch_descriptors': count}}
        opened = self._pending.pop(key, None)
        with self.lock:
            rows, syncs = (None, None) if opened is None else (self.step_rows - opened[0], self.syncs - opened[1])
        runtime, count = (None, None) if opened is None else opened[2:]
        if opened is None:
            self.gaps.add('V1_KERNEL_GRAPH_CAPTURE_WINDOW_UNAVAILABLE')
        return {'capture': {'declared_mode': mode, 'runtime_mode': runtime, 'batch_descriptors': count,
                            'returned': returned is True,
                            # The capture loop ran for every descriptor: a normal return (None) of a call
                            # with a capture runtime mode and at least one descriptor.
                            'captured': (returned is True and result is None and runtime in CAPTURE_RUNTIME_MODES
                                         and type(count) is int and count > 0),
                            'observer_rows_in_window': rows, 'syncs_in_window': syncs}}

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
        if point == CAPTURE:
            return self._capture(receiver, key, terminal, args, kwargs, result, returned)
        if point in (PREPARE, FORWARD, CONSUME):
            with self.lock:
                self.step_rows += 1
        if point == CONSUME:
            return {} if terminal else self._consume(receiver, args, kwargs)
        if point == PREPARE:
            if terminal:
                # RETURN, or RAISE when `returned` is False. A missing plan is a gap, not a check.
                public, reference = self._pending.pop(key, (None, None))
                if not returned or reference is None:
                    self.last_step = None
                    return {'tagged': public.get('tagged') if public else None}
                checked = self._check(reference)
                mrope = reference.get('uses_mrope') is True
                if not mrope:
                    digest = checked.get('positions_sha256') if checked.get('positions_match') is True else None
                elif reference.get('mrope_rewrite_possible'):
                    digest = None  # `_preprocess` may rewrite the buffer before the forward: not judged.
                else:
                    digest = checked.get('mrope_positions_sha256')
                # The rows `execute_model` gathers for compute_logits (first returned item), read only
                # after this step's synchronize; kept privately for the forward output digest.
                indices = None
                if checked.get('gpu_completion') is True and type(result) is tuple and len(result) == 3:
                    count = _numel(result[0])
                    if count is not None and 0 < count <= MAX_TOKENS:
                        indices = _host(result[0], 0, count)
                with self.lock:
                    self.steps += 1
                    self.last_step = {'tagged': True, 'total': reference['total'], 'sequence': self.steps,
                                      'uses_mrope': mrope, 'input_sha256': digest, 'logits_indices': indices}
                return {'tagged': True, 'step_sequence': self.steps, **checked}
            # A stale plan of an earlier call whose terminal was not observed is replaced here.
            public, reference = self._plan(receiver, args, kwargs)
            if public is None or (public.get('tagged') and reference is None):
                self.gaps.add('V1_KERNEL_GRAPH_PLAN_UNAVAILABLE')
            self._pending[key] = (public, reference)
            return {'plan': public}
        if point == FORWARD:
            if terminal:
                return self._forward_output(receiver, result, returned)
            with self.lock:
                self.forward_calls += 1
            row = self._forward(args, kwargs)
            if row['cudagraph_mode'] is None:
                self.gaps.add('V1_KERNEL_GRAPH_MODE_UNAVAILABLE')
            return row
        return {}
