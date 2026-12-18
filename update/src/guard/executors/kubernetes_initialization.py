"""LIF09 canonical single-stage observation; full experiment lineage remains separate."""
import uuid
from guard.collectors.file import load_bounded_json
from guard.adapters import vllm_initialization_sensor as sensor,vllm_initialization_metadata as metadata
from guard.adapters import vllm_initialization_release_sensor as init_release
from guard.adapters.vllm_lifecycle_profiles import source_hashes
from guard.adapters.vllm_campaign_lifecycle_sensor import CAMPAIGN_030_PROFILE, CAMPAIGN_031_PROFILE
from guard.adapters.vllm_lifecycle_release_catalog import CAMPAIGN_PROFILES as RELEASE_CAMPAIGN_PROFILES
from guard.adapters import vllm_ready_endpoint_sensor as endpoint_sensor,vllm_ready_endpoint_contract as endpoint_contract,vllm_ready_endpoint_metadata as endpoint_metadata
from guard.adapters import vllm_worker_generation_sensor as generation_sensor,vllm_worker_generation_metadata as generation_metadata
from guard.adapters import vllm_worker_initialization_sensor as joint_sensor,vllm_worker_initialization_metadata as joint_metadata
from guard.models import DataOrigin,ExecStatus,ORIGIN_STRENGTH,canonical_json,sha256_hex,utcnow
from guard.runtime.bounded import strict_json
from guard.runtime.engine_http import KubernetesBindingError
from guard.runtime.kubernetes_initialization import KubernetesInitializationHTTP,PROFILE as HTTP_PROFILE,SLOTS
from .http_common import Ctx,HttpCheckExecutor
from .kubernetes_lifecycle_capture import KubernetesLifecycleReader
from .lifecycle_session import capture_session
from guard.configuration import SHARED_LIFECYCLE_OPTION
from . import declared_record_absence, sensor_overlay_target, shared_session
from .initialization_contract import PROFILE,POLICY_TYPES,normalize_policy,stamp
from .initialization_normal_worker import (
    GENERATION_PROFILES, generation_release_supported, has_activation_contract, normal_worker_steps,
)
from .node_image_proof import PROFILE as NODE_IMAGE_PROOF_PROFILE


READINESS_PROFILE='kubernetes-mp-readiness-observation-v1'
CHECK_PROFILES={'LIF-09':PROFILE,'LIF-07':READINESS_PROFILE}

READINESS_POLICY_TYPES={**POLICY_TYPES,'required_readiness_items':'list[str]'}
READINESS_OBSERVATIONS={'init_required_readiness_items':'list','init_unverified_readiness_items':'list'}


def normalize_check_policy(check,values):
    if check.id!='LIF-07':return normalize_policy(values)
    if (type(values) is not dict or set(values)!=set(READINESS_POLICY_TYPES)
            or type(values['required_readiness_items']) is not list
            or any(type(value) is not str for value in values['required_readiness_items'])):
        raise ValueError('INITIALIZATION_READINESS_POLICY_INVALID')
    return normalize_policy({key:values[key] for key in POLICY_TYPES})


# Declared engine-record absence branch (2026-12-13, `declared_record_absence`): the run binding
# leaves the prepared hash out, every other policy rule is the one above.
DECLARED_OMIT=('init_prepared_sha256',)
DECLARED_CODES={'probe':'INITIALIZATION_PROBE_UNAVAILABLE','shape':'INITIALIZATION_NORMAL_HTTP_CONTROL_UNAVAILABLE',
    'window':'INITIALIZATION_POLICY_WINDOW_UNVERIFIED'}
DECLARED_SETTINGS=frozenset({'target','kubectl_binary','max_duration_seconds','node_image_verification',SHARED_LIFECYCLE_OPTION})


def normalize_declared_policy(check,values):
    """LIF-07 policy on the declared branch: the readiness items and every rule except the prepared hash."""
    if check.id!='LIF-07':raise ValueError('INITIALIZATION_PROFILE_UNSUPPORTED')
    if (type(values) is not dict or set(values)!=set(READINESS_POLICY_TYPES)-set(DECLARED_OMIT)
            or type(values['required_readiness_items']) is not list
            or any(type(value) is not str for value in values['required_readiness_items'])):
        raise ValueError('INITIALIZATION_READINESS_POLICY_INVALID')
    return normalize_policy({key:values[key] for key in POLICY_TYPES if key not in DECLARED_OMIT},omit=DECLARED_OMIT)


def _activation_observations(projection, trials, diagnostics, *, source_sha256, declared_phase):
    # Native executor correspondence and a direct HTTP control are separate observations.
    # Neither proves which request the external service gate admitted or when it admitted it.
    correspondence = [row for row in projection['correspondence']
        if row['same_process_interval_observed'] and row['ready_phase'] == row['aggregate_phase'] == 'RETURN']
    controls = [row for row in trials if row.get('binding_verified') is True
        and row.get('policy_window_verified') is True and row.get('normal_shape_verified') is True]
    steps = [{'step': 'native-initialization-correspondence', 'source_sha256': source_sha256,
              'declared_phase': declared_phase, **row} for row in correspondence]
    steps += [{'step': 'direct-initialization-normal-control', 'declared_phase': declared_phase, **row}
              for row in controls]
    missing = set(projection['missing']) | set(diagnostics)
    if not correspondence:
        missing.add('INITIALIZATION_NORMAL_NATIVE_CORRESPONDENCE_UNAVAILABLE')
    if not controls:
        missing.add('INITIALIZATION_BOUNDED_NORMAL_CONTROL_UNAVAILABLE')
    return {'activation_steps': steps, 'activation_violations': [], 'activation_missing': sorted(missing),
            'activation_scope_complete': False}


MP_EXECUTOR_NOT_LOADED = 'INITIALIZATION_MP_EXECUTOR_NOT_LOADED'
# The assignment module (InputProcessor.assign_request_id) every serving engine process path imports.
from guard.adapters.vllm_request_attempts import ASSIGNMENT_MODULE as REQUEST_PATH_MODULE
from guard.adapters import vllm_termination_sensor as _termination
from guard.adapters.vllm_worker_startup_contract import WORKER as _GPU_WORKER
from guard.adapters.vllm_baseline_slot_sampling import RUNNER as _GPU_MODEL_RUNNER
# Modules only the engine-core or a worker process loads (the 15th run's API server holds none of them,
# its engine core holds the scheduler and gpu_worker). A recording with a MODULE row of any of them is
# not the API server the 2026-12-09 LIF-07 decision exempts, except for the scheduler import of a
# recognized API server below (2026-12-15).
ENGINE_CORE_MODULES = frozenset((_termination.SCHED,))
WORKER_MODULES = frozenset((_termination.RUNNER, _GPU_WORKER, _GPU_MODEL_RUNNER))
ENGINE_CORE_OR_WORKER_MODULES = ENGINE_CORE_MODULES | WORKER_MODULES
# 2026-12-15 user decision (LIF-07 on 0.33): the API server is the recording with a verified MODULE row
# of the chat API router, which only the API server process imports.
API_SERVER_MODULES = frozenset((_termination.CHAT,))


def own_request_rows(packet, request_shas):
    """({request sha: [(recording index, seq)]}, latest engine monotonic ns) of this check's own rows.

    A row is this check's own when it names one of the requests it actually sent: an ASGI row by
    its `request_sha256`, or a native row whose metadata (route handler, request selection) carries
    it as `asgi_request_sha256`. Anything unreadable gives ({}, None).
    """
    shas = {sha for sha in request_shas if type(sha) is str and len(sha) == 64}
    found, latest = {}, None
    if not shas or not packet:
        return found, latest
    try:
        for index, item in enumerate(packet['recordings']):
            for row in (item.get('capture') or {}).get('records') or []:
                payload = row.get('payload') or {}
                names = {payload.get('request_sha256')} if row.get('event') == 'ASGI' else set()
                metadata = payload.get('metadata')
                if type(metadata) is dict:
                    names |= {value.get('asgi_request_sha256') for value in metadata.values() if type(value) is dict}
                for sha in names & shas:
                    found.setdefault(sha, []).append((index, row['seq']))
                    stamp = row['monotonic_ns']
                    if type(stamp) is not int:
                        return {}, None
                    latest = stamp if latest is None else max(latest, stamp)
    except (KeyError, TypeError, AttributeError):
        return {}, None
    return found, latest


def checkpoint_covered(packet, trials):
    """Shared-session coverage of this check's packet under the rule every member uses.

    With own rows of the attempted requests, every recording must end in a checkpoint at or after
    the latest of them, and a recording its process closed by exiting before the earliest of them
    (holding none) counts only under `lifecycle_checkpoint.exit_closed` (2026-12-04 user
    decision, `shared_session.covered`). Without own rows the checkpoint-only rule stays.
    """
    shas = [row.get('request_id_sha256') for row in trials if type(row) is dict and row.get('attempted') is True]
    match_rows, latest = own_request_rows(packet, shas)
    anchor, owned = shared_session.exit_anchor(packet, match_rows)
    if anchor is None or latest is None:
        return shared_session.covered(packet)
    return shared_session.covered(packet, latest, exit_anchor=anchor, owned=owned)


def _mp_wrappers_installed(payload, source_sha256):
    """A MODULE row of the multiproc executor that proves the member's wrappers are in place.

    The lifecycle loader emits `verified: true` (with the checked source and code digests) only after
    the initialization member's `instrument` returned, and that member sets its wrappers of
    `MultiprocExecutor._init_executor` and `WorkerProc.wait_for_ready*` inside `instrument` after its
    own source and target-code checks; any failure there emits `verified: false` instead. A forked
    child repeats the row with `inherited: true` and keeps the inherited wrappers. A wrapper that
    later finds changed code emits `verified: false` and calls the original unobserved.
    """
    return (payload.get('verified') is True and type(source_sha256) is str and len(source_sha256) == 64
            and payload.get('source_sha256') == source_sha256
            and type(payload.get('code_sha256')) is str and len(payload['code_sha256']) == 64
            and payload.get('inherited') in (None, True))


def mp_executor_not_loaded(packet, source_sha256=None):
    """True only when the whole captured session shows the multiproc executor was never constructed.

    The installed initialization member emits a MODULE row for the multiproc executor in every
    process that imports it (verified or not) and INITIALIZATION rows for every call of its wrapped
    `_init_executor` and `WorkerProc.wait_for_ready*` points. Every recording must be captured, a
    verified MODULE row of the request-path assignment module must show the lifecycle loader really
    owned the engine modules a competing import Finder can take (the 14th run lost input_processor,
    engine.core, scheduler and the multiproc executor that way: an install defect, never a
    collection limit), and no recording may hold an INITIALIZATION row.

    2026-12-09 user decision (DECISIONS "15차 캠페인 원인별 결정 5건", LIF-07): an imported module is not
    a constructed executor. The 15th run's API server (pid 1) imports the module, so its MODULE row
    alone no longer makes this False; every multiproc-executor MODULE row must instead prove the
    member's wrappers were installed in that process (`_mp_wrappers_installed`, with the profile's
    pinned `source_sha256`). With the wrappers installed and zero INITIALIZATION rows, the executor
    was never constructed in any recorded process. Without `source_sha256`, or with an unverified,
    differently pinned or incomplete row, any such row still makes this False.

    The exemption covers only the API server's import. The installed wrapper still calls the original
    without any row for a `MultiprocExecutor` subclass, after a disabled observer or while the observer
    is inactive, so zero INITIALIZATION rows prove nothing in a process that may construct the executor.
    A multiproc-executor MODULE row (installed or not) in a recording that also holds a MODULE row (verified or
    not) of an engine-core or worker module (`ENGINE_CORE_OR_WORKER_MODULES`) therefore still makes this
    False. Anything else is False.

    2026-12-15 user decision (LIF-07 on 0.33): the 0.33 API server (2026-12-11 pair run, pid 1) imports the
    scheduler and engine-core modules besides the multiproc executor, while its engine core (pid 102) holds
    the scheduler with gpu_worker and the model runners. In a recording that is the API server (a verified
    MODULE row of `API_SERVER_MODULES`) a scheduler row (`ENGINE_CORE_MODULES`) alone is not engine-side
    evidence, but only when another, non-API-server recording of the session holds a scheduler row too:
    the engine core then runs in its own process. Without that (an in-process engine core) the scheduler
    row keeps counting. Worker and model-runner rows (`WORKER_MODULES`) stay engine-side evidence in every
    recording, the API server's included.
    """
    try:
        recordings = packet['recordings']
        if not recordings:
            return False
        census = False
        shapes = []
        for item in recordings:
            capture = item.get('capture')
            if not capture or not capture.get('records'):
                return False
            mp_row = api_server = core = worker = False
            for row in capture['records']:
                event = row.get('event')
                payload = row.get('payload') or {}
                if event == 'INITIALIZATION':
                    return False
                if event == 'MODULE':
                    module = payload.get('module')
                    if module == sensor.MP:
                        if not _mp_wrappers_installed(payload, source_sha256):
                            return False
                        mp_row = True
                    core = core or module in ENGINE_CORE_MODULES
                    worker = worker or module in WORKER_MODULES
                    api_server = api_server or (payload.get('verified') is True and module in API_SERVER_MODULES)
                    census = census or (payload.get('verified') is True and module == REQUEST_PATH_MODULE)
            shapes.append((mp_row, api_server, core, worker))
        separate_core = any(core and not api_server for _, api_server, core, _ in shapes)
        for mp_row, api_server, core, worker in shapes:
            engine_side = worker or (core and not (api_server and separate_core))
            if mp_row and engine_side:
                return False
        return census
    except (KeyError, TypeError, AttributeError):
        return False


def aggregate_collection_limit(packet, projection, trials, diagnostics, transport, cleanup, *, stock, covered,
                               source_sha256=None):
    """The missing aggregate correspondence is a collection limit, not an execution failure.

    Only on the stock LIF-07 target, after a complete run: live checkpoint coverage holds, both
    normal requests were sent and verified (binding, policy window, normal shape), no other
    diagnostic, transport gap or cleanup error, no aggregate call or sample at all, and the
    session shows the multiproc executor was never constructed (`mp_executor_not_loaded` with the
    profile's pinned multiproc source, 2026-12-09: a single-GPU uniprocess deployment has no
    observation point). A constructed executor without rows stays an observer gap.
    """
    return bool(stock and covered is True and not diagnostics and not cleanup
                and type(transport) is dict and transport.get('collection_gap') is False
                and not transport.get('cleanup_errors')
                and not projection['correspondence'] and not projection['calls'] and not projection['samples']
                and trials and all(type(row) is dict and all(row.get(key) is True for key in (
                    'attempted', 'binding_verified', 'policy_window_verified', 'normal_shape_verified'))
                    for row in trials)
                and mp_executor_not_loaded(packet, source_sha256))


from .lifecycle_common_input_consumption import LifecycleCommonInputConsumer


class KubernetesInitializationExecutor(declared_record_absence.EnvironmentBinding, LifecycleCommonInputConsumer, HttpCheckExecutor):
    name='initialization';version='0.4.0';requires_roles=False;requires_route_scope=False;functional_via='engine'

    def __init__(self,cfg,*,runner=None,environ=None,expected_target_sha256=None,expected_prepared_sha256=None):
        super().__init__(cfg,environ=environ);self.runner=runner;self.expected_target=expected_target_sha256
        self.expected_prepared = expected_prepared_sha256

    def validate_policy(self,check,values):
        if CHECK_PROFILES.get(check.id)!=getattr(check,'collection_profile',None) or check.id not in CHECK_PROFILES:raise ValueError('INITIALIZATION_PROFILE_UNSUPPORTED')
        if self.bound_declared_absence(check) is not None:
            # Declared engine-record absence of the bound side (2026-12-13): no prepared hash exists.
            normalize_declared_policy(check,values);return
        normalize_check_policy(check,values)

    def _declared_inputs(self, check, env, policy_values):
        """Static inputs of the declared branch: the stock target and its pins, no prepared input or reader."""
        from guard.adapters.vllm_file_read_sensor import dependency
        from .run_binding import stages_for

        try:
            if (set(self.cfg) - DECLARED_SETTINGS or 'prepared' in self.cfg or self.b_common_inputs is not None
                    or self.expected_prepared is not None
                    or self.cfg.get('node_image_verification') not in (None, NODE_IMAGE_PROOF_PROFILE)):
                raise ValueError
            if any(type(v) is not str or not v for v in (env.model.id, env.model.revision)):
                raise ValueError
            if stages_for(check) == (1, 2):
                target = strict_json(dependency(self.cfg['target'], None), limit=65536)
            else:
                target = load_bounded_json(self.cfg['target'])
            target_hash = sha256_hex(canonical_json(target))
            start, end = normalize_declared_policy(check, policy_values)
            if (target.get('lab') is not False or target_hash != policy_values['init_target_sha256']
                    or env.ref().sha256 != policy_values['init_environment_sha256']
                    or self.expected_target is not None and target_hash != self.expected_target
                    or not start <= utcnow() <= end
                    or type(env.model.inventory_sha256) is not str or len(env.model.inventory_sha256) != 64):
                raise ValueError
        except (KeyError, ValueError, TypeError, RuntimeError, OSError):
            raise ValueError('INITIALIZATION_CONFIGURATION_INVALID') from None
        return target

    def _local_inputs(self, check, env, policy_values, *, connect=True):
        from guard.adapters.vllm_file_read_sensor import dependency
        from guard.collectors.lifecycle import load_initialization_prepared
        from .run_binding import stages_for

        canonical_generation = False
        try:
            if set(self.cfg)-{'target','prepared','kubectl_binary','max_duration_seconds','node_image_verification',SHARED_LIFECYCLE_OPTION}:
                raise ValueError
            if any(type(v) is not str or not v for v in (env.model.id,env.model.revision)):raise ValueError
            if stages_for(check) == (1, 2):
                target = strict_json(dependency(self.cfg['target'], None), limit=65536)
            else:
                target = load_bounded_json(self.cfg['target'])
            target_hash = sha256_hex(canonical_json(target))
            prepared = load_initialization_prepared(self.cfg['prepared'], env, expected_sha256=self.expected_prepared)
            start, end = normalize_check_policy(check, policy_values)
            if prepared['profile'] in GENERATION_PROFILES:
                required={item.key for item in check.required_observations}
                dedicated = {'init_worker_generation_events','init_worker_generation_candidates','init_ready_send_observations'}
                if prepared['profile'] == endpoint_sensor.PROFILE:
                    dedicated |= {'init_ready_endpoint_events','init_ready_endpoint_candidates'}
                canonical_generation = not dedicated <= required
                if canonical_generation and not (
                        policy_values['init_phase'] == 'normal' and has_activation_contract(check)):
                    raise ValueError
            if (target_hash!=policy_values['init_target_sha256'] or env.ref().sha256!=policy_values['init_environment_sha256']
                    or self.expected_target is not None and target_hash!=self.expected_target or prepared['profile'] not in {sensor.PROFILE,CAMPAIGN_030_PROFILE,CAMPAIGN_031_PROFILE,*RELEASE_CAMPAIGN_PROFILES,init_release.PROFILE,joint_sensor.PROFILE,generation_sensor.PROFILE,endpoint_sensor.PROFILE}
                    or sha256_hex(canonical_json(prepared))!=policy_values['init_prepared_sha256'] or not start<=utcnow()<=end or type(env.model.inventory_sha256) is not str or len(env.model.inventory_sha256)!=64):raise ValueError
        except (KeyError,ValueError,TypeError,RuntimeError,OSError):raise ValueError('INITIALIZATION_CONFIGURATION_INVALID') from None
        if canonical_generation and not generation_release_supported(env, prepared['profile']):
            raise ValueError('INITIALIZATION_NORMAL_WORKER_RELEASE_UNSUPPORTED')
        needs_node_proof = canonical_generation and prepared['profile'] == endpoint_sensor.PROFILE
        if needs_node_proof and self.cfg.get('node_image_verification') != NODE_IMAGE_PROOF_PROFILE:
            raise ValueError('INITIALIZATION_NORMAL_NODE_IMAGE_PROOF_CONFIGURATION_REQUIRED')
        stock = target.get('lab') is False and check.id == 'LIF-07'
        # 2026-12-09 user decision (DECISIONS "15차 캠페인 원인별 결정 5건", LIF-07): the stock LIF-07
        # reader may also ask for the read-only node image proof, like the other shared-session members
        # (LIF-10·12·14, REQ-12). It only adds a verification; only the exact profile is accepted, and a lab
        # target keeps the endpoint-profile rule above (LIF-09 stays lab-only below).
        stock_proof = (stock and not needs_node_proof
                       and self.cfg.get('node_image_verification') == NODE_IMAGE_PROOF_PROFILE)
        if 'node_image_verification' in self.cfg and not (
                (needs_node_proof and target.get('lab') is True) or stock_proof):
            raise ValueError('INITIALIZATION_CONFIGURATION_INVALID')
        if target.get('lab') is False and not stock:
            raise KubernetesBindingError()  # LIF-09 stays lab-only.
        self._stock_summary = {'diagnostic_codes': []}
        if stock:
            # 2026-12-04 user decision: a stock target with its exact declared overlay, admitted inside the
            # transport (Pod qualified; LIF-07 sends only two normal completions, no state change).
            if not sensor_overlay_target.statically_declared(target, sensor_overlay_target.READER_PARTS):
                raise KubernetesBindingError()
            if not connect:
                return target, prepared, None
        admission = ((lambda base: sensor_overlay_target.admit(target, base, self._stock_summary,
                                                               parts=sensor_overlay_target.READER_PARTS, state_change=False))
                     if stock else None)
        try:
            transport=KubernetesInitializationHTTP(target,env,runner=self.runner,duration=self.cfg.get('max_duration_seconds',120),
                binary=self.cfg.get('kubectl_binary','kubectl'),stock_admission=admission)
        except KubernetesBindingError:
            detail = self._stock_summary.get('stock_overlay_admission')
            if stock and detail is not None and not detail.get('admitted'):
                raise ValueError('; '.join([sensor_overlay_target.UNQUALIFIED, *detail['diagnostic_codes']])) from None
            raise
        return target, prepared, transport

    @staticmethod
    def _stock_native_target(target, env):
        """The stock reader target from the hashed target alone (static, no Kubernetes read)."""
        from .kubernetes_lifecycle_capture import validate_target
        kubernetes = target['kubernetes']
        native = {'schema': 'guard-kubernetes-lifecycle-target/1', 'lab': False, 'run_id': kubernetes['run_id'],
                  'environment_ref': env.ref().model_dump(mode='json'),
                  'kubernetes': {'context': kubernetes['context'], 'engine': kubernetes['engine']}}
        try:
            validate_target(native, env, overlay_qualified=True)
        except ValueError:
            raise KubernetesBindingError() from None
        return native

    @staticmethod
    def _native_target(target, env, transport):
        return {'schema': 'guard-kubernetes-lifecycle-target/1', 'lab': target['lab'],
            'run_id': transport.binding['run_id'], 'environment_ref': env.ref().model_dump(mode='json'),
            'kubernetes': {'context': transport.binding['context'], 'engine': transport.binding['engine']}}

    def _native_reader(self, native_target, env, prepared, overlay_qualification=None):
        options = ({'node_image_verification': self.cfg['node_image_verification']}
                   if 'node_image_verification' in self.cfg else {})
        if overlay_qualification is not None:
            options['overlay_qualification'] = overlay_qualification
        return KubernetesLifecycleReader(native_target, env, prepared, runner=self.runner,
            binary=self.cfg.get('kubectl_binary', 'kubectl'), duration=self.cfg.get('max_duration_seconds', 120),
            **options)

    def prepared_inputs(self, check, env, policy_values):
        """Validate local inputs only, without taking ownership snapshots or dispatching."""
        self.bind_environment(env)
        self.validate_policy(check, policy_values)
        if self.bound_declared_absence(check) is not None:
            # Declared engine-record absence: no prepared input, overlay declaration or reader to check.
            return self._declared_inputs(check, env, policy_values), None, None
        try:
            target, prepared, transport = self._local_inputs(check, env, policy_values, connect=False)
            if transport is None:
                # Stock target (LIF-07): the static overlay declaration and the stock reader target only;
                # no Pod or namespace read before dispatch (the admission runs in `run`).
                self._stock_native_target(target, env)
            else:
                self._native_reader(self._native_target(target, env, transport), env, prepared)
        except KubernetesBindingError as exc:
            raise ValueError(str(exc)) from None
        return target, prepared, transport

    def run(self,check,env,policy_values,adapter,workdir):
        self.bind_environment(env)
        self.validate_policy(check, policy_values)
        if adapter is None:
            raise ValueError('INITIALIZATION_CONFIGURATION_INVALID')
        absence = self.bound_declared_absence(check)
        if absence is not None:
            return self._run_declared(check, env, policy_values, adapter, workdir, absence)
        target, prepared, transport = self._local_inputs(check, env, policy_values)
        ctx=Ctx(check=check,env=env,adapter=adapter,target=target,policy_values=policy_values,timeout=10,allow_mutating=False,
            keys={'none':None},secrets=[],cprobe=transport,workdir=workdir,started=utcnow(),http_probe_profile=HTTP_PROFILE)
        ctx._init_prepared=prepared;return self._finish(ctx)

    def _run_declared(self, check, env, policy_values, adapter, workdir, absence):
        """Stock branch of a declared engine-record absence (2026-12-13): the two normal completions only."""
        from guard.runtime.kubernetes_stock_normal import KubernetesStockNormalHTTP, PROFILE as STOCK_PROFILE
        target = self._declared_inputs(check, env, policy_values)
        transport = KubernetesStockNormalHTTP(target, env, procedure='lif09', runner=self.runner,
            duration=self.cfg.get('max_duration_seconds', 120), binary=self.cfg.get('kubectl_binary', 'kubectl'))
        ctx = Ctx(check=check, env=env, adapter=adapter, target=target, policy_values=policy_values, timeout=10,
            allow_mutating=False, keys={'none': None}, secrets=[], cprobe=transport, workdir=workdir, started=utcnow(),
            http_probe_profile=STOCK_PROFILE)
        ctx._declared_absence = absence
        return self._finish(ctx)

    def _collect_declared(self, ctx):
        """LIF-07 on the declared branch: the before and after normal completions, no reader or engine record.

        The same activation rule as the observed path: a verified normal request is a
        `direct-initialization-normal-control` step; the native correspondence stays missing, here with
        the release's declared cause.
        """
        start, end = normalize_declared_policy(ctx.check, ctx.policy_values)
        absence = ctx._declared_absence
        cause = absence['cause']
        diagnostics = []
        trials = declared_record_absence.send_procedure(ctx.cprobe, 'lif09', tuple(('lif09-' + slot, slot) for slot in SLOTS),
                                                        start, end, diagnostics, DECLARED_CODES)
        for row in trials:
            row.update(binding_verified=row['binding_verified_before_after'], declared_observation_kind=None,
                       fault_activation_verified=False, service_gate_verified=False, all_preparation_stages_verified=False)
        http = declared_record_absence.report(ctx.cprobe, diagnostics, 'INITIALIZATION_HTTP_REPORT_UNAVAILABLE')
        codes = list(dict.fromkeys(diagnostics))
        ctx._init_cleanup = list(http['cleanup_errors'])
        ctx._init_gap = bool(codes or http['collection_gap'] or ctx._init_cleanup)
        ctx._init_diagnostic_codes = tuple(codes)
        phase = ctx.policy_values['init_phase']
        missing = [cause, 'INITIALIZATION_ENGINE_RECORDS_NOT_READ']
        summary = {'profile': ctx.check.collection_profile, 'declared_phase': phase,
            'declared_scenario_sha256': ctx.policy_values['init_scenario_sha256'], 'trials': trials, 'native': None,
            'projection': None, 'transport': http, 'reader': None, 'worker_startup': None,
            'sealed_selected_session': False, 'diagnostic_codes': codes, 'collection_limits': [],
            'fixture': declared_record_absence.fixture(PROFILE, 'lif09'), 'failure_control_implemented': False,
            'failure_activation_verified': False, 'cross_phase_lineage_verified': False, 'whole_scope_complete': False,
            'actual_worker_gpu_release_verified': False, 'target_class': declared_record_absence.TARGET_CLASS,
            'declared_record_absence': declared_record_absence.summary_record(absence, self.cfg)}
        observations = {'init_ready_endpoint_events': [], 'init_ready_endpoint_candidates': [],
            'init_worker_generation_events': [], 'init_worker_generation_candidates': [], 'init_ready_send_observations': [],
            'init_worker_startup_events': [], 'init_worker_startup_candidates': [], 'init_worker_startup_missing': list(missing),
            'init_observation_trials': trials, 'init_native_samples': [], 'init_native_calls': [], 'init_correspondence': [],
            'init_missing': list(missing), 'init_producer_authenticated': False, 'init_all_preparation_verified': False,
            'init_service_gate_verified': False, 'init_cross_phase_lineage_verified': False, 'init_scope_complete': False}
        if ctx.check.id == 'LIF-07':
            observations['init_required_readiness_items'] = list(ctx.policy_values['required_readiness_items'])
            observations['init_unverified_readiness_items'] = list(ctx.policy_values['required_readiness_items'])
        if has_activation_contract(ctx.check):
            controls = [row for row in trials if row['binding_verified'] is True
                        and row['policy_window_verified'] is True and row['normal_shape_verified'] is True]
            gaps = {*missing, *codes, 'INITIALIZATION_NORMAL_NATIVE_CORRESPONDENCE_UNAVAILABLE'}
            if not controls:
                gaps.add('INITIALIZATION_BOUNDED_NORMAL_CONTROL_UNAVAILABLE')
            observations.update(
                activation_steps=[{'step': 'direct-initialization-normal-control', 'declared_phase': phase, **row}
                                  for row in controls],
                activation_violations=[], activation_missing=sorted(gaps), activation_scope_complete=False)
        normal = {'attempted': bool(trials and trials[0]['attempted']), 'succeeded': None,
            'detail': 'Single declared startup stage: bounded HTTP normal completions only; the engine initialization '
                      'records are declared absent for this release.'}
        return {k: {'value': v, 'collected': True} for k, v in observations.items()}, normal, [], summary

    def collect(self,ctx):
        if getattr(ctx, '_declared_absence', None) is not None:
            return self._collect_declared(ctx)
        start,end=normalize_check_policy(ctx.check,ctx.policy_values);token=uuid.uuid4().hex;reader=None;packet=None;sealed=False;trials=[];diagnostics=[];checkpoint=None
        shared=self.cfg.get(SHARED_LIFECYCLE_OPTION) is True
        native_target = self._native_target(ctx.target, ctx.env, ctx.cprobe)
        stock = getattr(ctx.cprobe, 'stock_admission', None)
        stock_summary = {'stock_overlay_admission': dict(self._stock_summary.get('stock_overlay_admission') or {}),
                         'diagnostic_codes': diagnostics} if stock is not None else None
        try:
            reader = self._native_reader(native_target, ctx.env, ctx._init_prepared,
                (stock or {}).get('qualification'))
            reader.snapshot()
            for slot in SLOTS:
                row={'case_id':'lif09-'+slot,'request_id_sha256':sha256_hex(('byul-lif09-'+token+'-'+slot).encode()),
                    'attempted':False,'started_at':None,'finished_at':None,'policy_window_verified':False,
                    'fault_activation_verified':False,'declared_observation_kind':slot.removeprefix('observe-') if slot.startswith('observe-') else None}
                trials.append(row)
                try:
                    now=utcnow()
                    if not start<=now<=end:raise ValueError
                    row.update(attempted=True,started_at=now.isoformat());row.update(ctx.cprobe.perform(slot,'byul-lif09-'+token+'-'+slot))
                    if ctx.policy_values['init_phase'] in {'normal','recovered-normal'} and not row['normal_shape_verified']:diagnostics.append('INITIALIZATION_NORMAL_HTTP_CONTROL_UNAVAILABLE')
                except Exception:diagnostics.append('INITIALIZATION_PROBE_UNAVAILABLE')
                finally:
                    if row['attempted']:row['finished_at']=utcnow().isoformat()
                    row['policy_window_verified']=bool(row['started_at'] and start<=stamp(row['started_at'])<=stamp(row['finished_at'])<=end)
                    if row['attempted'] and not row['policy_window_verified']:diagnostics.append('INITIALIZATION_POLICY_WINDOW_UNVERIFIED')
        except Exception:diagnostics.append('INITIALIZATION_PREFLIGHT_UNAVAILABLE')
        finally:
            if reader is not None and shared:
                import time
                time.sleep(shared_session.CHECKPOINT_SETTLE_SECONDS)
            if reader is not None:
                if not shared:
                    try:sealed=reader.seal_session().get('sealed') is True
                    except Exception:pass
                    if not sealed:diagnostics.append('INITIALIZATION_SESSION_SEAL_UNAVAILABLE')
                try:
                    engine=reader.binding['engine'];packet=capture_session(reader,native_target,container=engine['container'],image=engine['image'],
                        prepared=ctx._init_prepared,owner_identity=reader.owner_identity,read_file=reader.read_file,image_check=reader.image_check,checkpoint=shared)
                    if not packet.get('recorded_files_covered'):diagnostics.append('INITIALIZATION_NATIVE_COVERAGE_UNAVAILABLE')
                    if shared:
                        checkpoint=checkpoint_covered(packet,trials)
                        if not checkpoint:diagnostics.append('INITIALIZATION_CHECKPOINT_COVERAGE_UNAVAILABLE')
                except Exception:diagnostics.append('INITIALIZATION_CAPTURE_UNAVAILABLE')
                if stock is not None:
                    # The same Pod still qualifies after the requests and reads (TOCTOU bound); a gap only.
                    sensor_overlay_target.recheck_admission(stock, ctx.target, ctx.cprobe.base, stock_summary)
        source_sha256 = source_hashes(ctx._init_prepared['profile'])[sensor.MP]
        projection=metadata.project(packet,ctx.policy_values,source_sha256=source_sha256)
        http=ctx.cprobe.report();read_report=reader.report() if reader else None
        if any(not row['source_process_binding_observed'] for row in projection['calls']):
            diagnostics.append('INITIALIZATION_RECORDING_PROCESS_BINDING_UNAVAILABLE')
        worker={'events':[],'model_candidates':[],'missing':['worker_startup_profile_not_selected']}
        if ctx._init_prepared['profile']==endpoint_sensor.PROFILE:
            try:worker=endpoint_metadata.project(packet,ctx._init_prepared)
            except (ValueError,KeyError,TypeError,OSError,RuntimeError):
                worker['missing']=['ready_endpoint_projection_unavailable'];diagnostics.append('INITIALIZATION_READY_ENDPOINT_UNAVAILABLE')
            if not worker.get('endpoint_events'):diagnostics.append('INITIALIZATION_READY_ENDPOINT_OBSERVATION_UNAVAILABLE')
            if any(code.startswith('ready_endpoint_') for code in worker['missing']):diagnostics.append('INITIALIZATION_READY_ENDPOINT_PARTIAL')
        if ctx._init_prepared['profile']==generation_sensor.PROFILE:
            try:worker=generation_metadata.project(packet,ctx._init_prepared)
            except (ValueError,KeyError,TypeError,OSError,RuntimeError):
                worker['missing']=['worker_generation_projection_unavailable'];diagnostics.append('INITIALIZATION_WORKER_GENERATION_UNAVAILABLE')
            if not worker.get('generation_events'):diagnostics.append('INITIALIZATION_WORKER_GENERATION_OBSERVATION_UNAVAILABLE')
            if any(code in worker['missing'] for code in ('worker_generation_unique_call_pair_unavailable','worker_ready_pipe_unique_call_pair_unavailable','worker_generation_calls-bound')):
                diagnostics.append('INITIALIZATION_WORKER_GENERATION_PARTIAL')
        if ctx._init_prepared['profile']==joint_sensor.PROFILE:
            try:worker=joint_metadata.project(packet,ctx._init_prepared)
            except (ValueError,KeyError,TypeError,OSError,RuntimeError):
                worker['missing']=['worker_startup_projection_unavailable'];diagnostics.append('INITIALIZATION_WORKER_PROJECTION_UNAVAILABLE')
            if not worker['events']:diagnostics.append('INITIALIZATION_WORKER_OBSERVATION_UNAVAILABLE')
            if any(code in worker['missing'] for code in ('worker_startup_unique_call_pair_unavailable','worker_startup_observer_close_incomplete','worker_startup_observer_call_bound')):
                diagnostics.append('INITIALIZATION_WORKER_PARTIAL_OBSERVATION')
        ctx._init_cleanup=list(http['cleanup_errors'])
        if read_report and read_report.get('parent_cleanup_unverified'):ctx._init_cleanup.append('INITIALIZATION_PARENT_CLEANUP_UNVERIFIED')
        limits=[]
        if not projection['correspondence']:
            # Stock LIF-07 on a deployment that never loads the multiproc executor: a recorded
            # collection limit (activation_missing, summary); the run stays COMPLETED and the
            # verdict FAIL (PASS not established). Everything else stays a gate (ABORTED).
            if aggregate_collection_limit(packet,projection,trials,diagnostics,http,ctx._init_cleanup,
                    stock=stock is not None and ctx.check.id=='LIF-07',covered=checkpoint,source_sha256=source_sha256):
                limits.append(MP_EXECUTOR_NOT_LOADED)
            else:diagnostics.append('INITIALIZATION_AGGREGATE_CORRESPONDENCE_UNAVAILABLE')
        ctx._init_gap=bool(diagnostics or http['collection_gap'] or ctx._init_cleanup)
        ctx._init_diagnostic_codes=tuple(diagnostics)
        summary={'profile':ctx.check.collection_profile,'declared_phase':ctx.policy_values['init_phase'],
            'declared_scenario_sha256':ctx.policy_values['init_scenario_sha256'],'trials':trials,'native':packet,'projection':projection,
            'transport':http,'reader':read_report,'worker_startup':worker,'sealed_selected_session':sealed,'diagnostic_codes':diagnostics,'collection_limits':limits,
            'fixture':{'profile':PROFILE},'failure_control_implemented':False,'failure_activation_verified':False,
            'cross_phase_lineage_verified':False,'whole_scope_complete':False,'actual_worker_gpu_release_verified':False}
        if stock_summary is not None:
            summary['stock_overlay_admission']=stock_summary['stock_overlay_admission'];summary['target_class']=sensor_overlay_target.TARGET_CLASS
        observations={'init_ready_endpoint_events':worker.get('endpoint_events',[]),'init_ready_endpoint_candidates':worker.get('endpoint_candidates',[]),'init_worker_generation_events':worker.get('generation_events',[]),'init_worker_generation_candidates':worker.get('generation_candidates',[]),
            'init_ready_send_observations':worker.get('ready_sends',[]),'init_worker_startup_events':worker['events'],'init_worker_startup_candidates':worker['model_candidates'],
            'init_worker_startup_missing':worker['missing'],'init_observation_trials':trials,'init_native_samples':projection['samples'],'init_native_calls':projection['calls'],
            'init_correspondence':projection['correspondence'],'init_missing':projection['missing'],'init_producer_authenticated':False,
            'init_all_preparation_verified':False,'init_service_gate_verified':False,'init_cross_phase_lineage_verified':False,'init_scope_complete':False}
        if ctx.check.id=='LIF-07':
            observations['init_required_readiness_items']=list(ctx.policy_values['required_readiness_items'])
            observations['init_unverified_readiness_items']=list(ctx.policy_values['required_readiness_items'])
        if has_activation_contract(ctx.check):
            phase = ctx.policy_values['init_phase']
            activation = _activation_observations(projection, trials, [*diagnostics, *limits], source_sha256=source_sha256,
                declared_phase=phase)
            if phase == 'normal' and ctx._init_prepared['profile'] in GENERATION_PROFILES:
                steps = normal_worker_steps(packet, ctx._init_prepared, worker, declared_phase=phase,
                    expected_ranks=ctx.policy_values['init_expected_ranks'], sealed=sealed)
                activation['activation_steps'].extend(steps)
                if not steps:
                    missing = {*activation['activation_missing'], 'INITIALIZATION_NORMAL_WORKER_SOURCE_UNAVAILABLE'}
                    if (ctx._init_prepared['profile'] == endpoint_sensor.PROFILE
                            and not (read_report or {}).get('node_runtime_image_verified')):
                        missing.add('INITIALIZATION_NORMAL_NODE_IMAGE_PROOF_UNVERIFIED')
                    activation['activation_missing'] = sorted(missing)
            observations.update(activation)
        return {k:{'value':v,'collected':True} for k,v in observations.items()},{'attempted':bool(trials and trials[0]['attempted']),
            'succeeded':None,'detail':'Single declared startup stage: same-process readiness/aggregate facts, bounded HTTP admission samples; independent failure, full model readiness and repaired launch lineage unverified.'},[],summary

    def _finish(self,ctx):
        draft=super()._finish(ctx)
        # A stock target under its admitted overlay is DECLARED at most (2026-12-03 D2); a lab target,
        # an injected runner or an EXAMPLE environment stays EXAMPLE as before.
        ceiling=(DataOrigin.EXAMPLE if self.runner is not None or ctx.env.data_origin==DataOrigin.EXAMPLE
                 or ctx.target.get('lab') is not False else DataOrigin.DECLARED)
        draft.data_origin=min(draft.data_origin,ceiling,key=lambda value:ORIGIN_STRENGTH[value])
        if ctx._init_gap:
            draft.status=ExecStatus.ABORTED
            if draft.abort_reason is None:
                codes=sorted(set(tuple(getattr(ctx,'_init_diagnostic_codes',()))+tuple(ctx._init_cleanup)))
                draft.abort_reason='; '.join(codes) or 'INITIALIZATION_COLLECTION_INCOMPLETE'
        draft.cleanup_errors.extend(ctx._init_cleanup);return draft
