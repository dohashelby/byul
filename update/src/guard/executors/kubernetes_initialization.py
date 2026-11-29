"""LIF09 canonical single-stage observation; full experiment lineage remains separate."""
import uuid
from guard.collectors.file import load_bounded_json
from guard.adapters.engine_profiles import supports
from guard.adapters import vllm_initialization_sensor as sensor,vllm_initialization_metadata as metadata
from guard.adapters import vllm_initialization_release_sensor as init_release
from guard.adapters.vllm_lifecycle_profiles import source_hashes
from guard.adapters import vllm_ready_endpoint_sensor as endpoint_sensor,vllm_ready_endpoint_contract as endpoint_contract,vllm_ready_endpoint_metadata as endpoint_metadata
from guard.adapters import vllm_worker_generation_sensor as generation_sensor,vllm_worker_generation_metadata as generation_metadata
from guard.adapters import vllm_worker_initialization_sensor as joint_sensor,vllm_worker_initialization_metadata as joint_metadata
from guard.models import DataOrigin,ExecStatus,canonical_json,sha256_hex,utcnow
from guard.runtime.bounded import strict_json
from guard.runtime.engine_http import KubernetesBindingError
from guard.runtime.kubernetes_initialization import KubernetesInitializationHTTP,PROFILE as HTTP_PROFILE,SLOTS
from .http_common import Ctx,HttpCheckExecutor
from .kubernetes_lifecycle_capture import KubernetesLifecycleReader
from .lifecycle_session import capture_session
from .initialization_contract import PROFILE,POLICY_TYPES,normalize_policy,stamp
from .node_image_proof import PROFILE as NODE_IMAGE_PROOF_PROFILE


READINESS_PROFILE='kubernetes-mp-readiness-observation-v1'
CHECK_PROFILES={'LIF-09':PROFILE,'LIF-07':READINESS_PROFILE}

READINESS_POLICY_TYPES={**POLICY_TYPES,'required_readiness_items':'list[str]'}
READINESS_OBSERVATIONS={'init_required_readiness_items':'list','init_unverified_readiness_items':'list'}
ACTIVATION_OBSERVATIONS = {'activation_steps', 'activation_violations', 'activation_missing', 'activation_scope_complete'}


def normalize_check_policy(check,values):
    if check.id!='LIF-07':return normalize_policy(values)
    if (type(values) is not dict or set(values)!=set(READINESS_POLICY_TYPES)
            or type(values['required_readiness_items']) is not list
            or any(type(value) is not str for value in values['required_readiness_items'])):
        raise ValueError('INITIALIZATION_READINESS_POLICY_INVALID')
    return normalize_policy({key:values[key] for key in POLICY_TYPES})


def _activation_observations(projection, trials, diagnostics, *, source_sha256, declared_phase,
                             require_normal_receipt=False):
    # Native executor correspondence and a direct HTTP control are separate observations.
    # Neither proves which request the external service gate admitted or when it admitted it.
    correspondence = [row for row in projection['correspondence']
        if row['same_process_interval_observed'] and row['ready_phase'] == row['aggregate_phase'] == 'RETURN']
    missing = set(projection['missing']) | set(diagnostics)
    if require_normal_receipt:
        correspondence = [row for row in correspondence if 'source_recording' in row]
        if not correspondence:
            missing.add('INITIALIZATION_NORMAL_SOURCE_RECORDING_UNAVAILABLE')
    failure_propagation = [row for row in projection['correspondence']
        if (declared_phase == 'partial-failure' and row.get('ready_failure_propagation_observed') is True
            and 'source_failure_recording' in row)]
    controls = [row for row in trials if row.get('binding_verified') is True
        and row.get('policy_window_verified') is True and row.get('normal_shape_verified') is True]
    steps = [{'step': 'native-initialization-correspondence', 'source_sha256': source_sha256,
              'declared_phase': declared_phase, **row} for row in correspondence]
    steps += [{'step': 'native-initialization-failure-propagation', 'source_sha256': source_sha256,
               'declared_phase': declared_phase, **row} for row in failure_propagation]
    steps += [{'step': 'direct-initialization-normal-control', 'declared_phase': declared_phase, **row}
              for row in controls]
    if not correspondence:
        missing.add('INITIALIZATION_NORMAL_NATIVE_CORRESPONDENCE_UNAVAILABLE')
    if declared_phase == 'partial-failure' and not failure_propagation:
        missing.add('INITIALIZATION_FAILURE_PROPAGATION_RECEIPT_UNAVAILABLE')
    if not controls:
        missing.add('INITIALIZATION_BOUNDED_NORMAL_CONTROL_UNAVAILABLE')
    return {'activation_steps': steps, 'activation_violations': [], 'activation_missing': sorted(missing),
            'activation_scope_complete': False}


def _worker_ready_send_steps(packet, worker, session, expected_ranks, *, declared_phase):
    """Retain a selected worker's local send, its original file and the paired event positions."""
    if not packet or packet.get('session') != session or declared_phase not in {'normal', 'recovered-normal'}:
        return []
    ranks = {int(rank) for rank in expected_ranks}
    mains = {(row['recording'], row['call_sha256']): row for row in worker.get('generation_events', [])
        if row['point'] == 'WorkerProc.worker_main' and row['phase'] == 'CALL'
        and row['process_binding_verified'] is True and row['source_verified'] is True and row['rank'] in ranks}
    steps = []
    for send in worker.get('ready_sends', []):
        if (send['status'] != 'READY' or send['original_send_return_observed'] is not True
                or send['process_binding_verified'] is not True):
            continue
        index = send['recording']
        main = mains.get((index, send['main_call_sha256']))
        if main is None:
            continue
        capture = packet['recordings'][index]['capture']
        provenance = capture.get('provenance') or {}
        summary = capture.get('summary') or {}
        start, end = send['start_seq'], send['end_seq']
        records = capture['records']
        if (provenance.get('owner_binding_verified') is not True
                or capture.get('image_digest_verified') is not True
                or not generation_metadata.fingerprint(provenance.get('capture_sha256'))
                or summary.get('recording_closed') is not True or summary.get('discarded_tail_bytes') != 0
                or not 0 <= main['event_seq'] < start < end < len(records)):
            continue
        returned = records[end]['payload']
        steps.append({'step': 'native-worker-ready-send-return', 'declared_phase': declared_phase,
            'rank': main['rank'], 'session_sha256': main['session_sha256'], 'pid': main['pid'],
            'start_ticks': main['start_ticks'], 'main_call_sha256': main['call_sha256'],
            'pipe_call_sha256': send['pipe_call_sha256'], 'source_sha256': main['source_sha256'],
            'delegate_code_sha256': returned['delegate_code_sha256'],
            'operation_started_ns': returned['operation_started_ns'], 'operation_finished_ns': returned['operation_finished_ns'],
            'recording': index, 'source_recording': {'sha256': provenance['capture_sha256'],
                'worker_main_call_seq': main['event_seq'], 'send_call_and_return_seq': [start, end],
                'image_digest_verified': True},
            'all_model_loads_verified': False, 'service_gate_verified': False})
    return steps


from .lifecycle_common_input_consumption import LifecycleCommonInputConsumer


class KubernetesInitializationExecutor(LifecycleCommonInputConsumer, HttpCheckExecutor):
    name='initialization';version='0.4.0';requires_roles=False;requires_route_scope=False;functional_via='engine'

    def __init__(self,cfg,*,runner=None,environ=None,expected_target_sha256=None,expected_prepared_sha256=None):
        super().__init__(cfg,environ=environ);self.runner=runner;self.expected_target=expected_target_sha256
        self.expected_prepared = expected_prepared_sha256

    def validate_policy(self,check,values):
        if CHECK_PROFILES.get(check.id)!=getattr(check,'collection_profile',None) or check.id not in CHECK_PROFILES:raise ValueError('INITIALIZATION_PROFILE_UNSUPPORTED')
        normalize_check_policy(check,values)

    def _local_inputs(self, check, env, policy_values, *, checked_at=None):
        from guard.adapters.vllm_file_read_sensor import dependency
        from guard.collectors.lifecycle import load_initialization_prepared
        from .run_binding import stages_for

        try:
            stages = stages_for(check)
            if checked_at is not None and (stages != (1, 2) or policy_values['init_phase'] != 'normal'):
                raise ValueError
            if set(self.cfg)-{'target','prepared','kubectl_binary','max_duration_seconds','node_image_verification'}:raise ValueError
            if any(type(v) is not str or not v for v in (env.model.id,env.model.revision)):raise ValueError
            if stages == (1, 2):
                target = strict_json(dependency(self.cfg['target'], None), limit=65536)
            else:
                target = load_bounded_json(self.cfg['target'])
            target_hash = sha256_hex(canonical_json(target))
            prepared = load_initialization_prepared(self.cfg['prepared'], env, expected_sha256=self.expected_prepared)
            start, end = normalize_check_policy(check, policy_values)
            if 'node_image_verification' in self.cfg and (
                    self.cfg['node_image_verification'] != NODE_IMAGE_PROOF_PROFILE
                    or check.id != 'LIF-07'
                    or policy_values['init_phase'] not in {'normal', 'recovered-normal'}
                    or prepared['profile'] not in {generation_sensor.PROFILE, endpoint_sensor.PROFILE}
                    or not supports(env.engine.name, env.engine.version, 'worker_readiness')):
                raise ValueError
            if prepared['profile'] in {generation_sensor.PROFILE,endpoint_sensor.PROFILE}:
                required = {item.key for item in check.required_observations}
                canonical = (check.id == 'LIF-07' and ACTIVATION_OBSERVATIONS <= required
                             and supports(env.engine.name, env.engine.version, 'worker_readiness'))
                legacy = {'init_worker_generation_events', 'init_worker_generation_candidates', 'init_ready_send_observations'}
                if prepared['profile'] == endpoint_sensor.PROFILE:
                    legacy |= {'init_ready_endpoint_events', 'init_ready_endpoint_candidates'}
                if not canonical and not legacy <= required:
                    raise ValueError
            observed_at = utcnow() if checked_at is None else checked_at
            if (target_hash!=policy_values['init_target_sha256'] or env.ref().sha256!=policy_values['init_environment_sha256']
                    or self.expected_target is not None and target_hash!=self.expected_target or prepared['profile'] not in {sensor.PROFILE,init_release.PROFILE,joint_sensor.PROFILE,generation_sensor.PROFILE,endpoint_sensor.PROFILE}
                    or sha256_hex(canonical_json(prepared))!=policy_values['init_prepared_sha256'] or not start<=observed_at<=end or type(env.model.inventory_sha256) is not str or len(env.model.inventory_sha256)!=64):raise ValueError
        except (KeyError,ValueError,TypeError,RuntimeError,OSError):raise ValueError('INITIALIZATION_CONFIGURATION_INVALID') from None
        transport=KubernetesInitializationHTTP(target,env,runner=self.runner,duration=self.cfg.get('max_duration_seconds',120),binary=self.cfg.get('kubectl_binary','kubectl'))
        return target, prepared, transport

    @staticmethod
    def _native_target(target, env, transport):
        return {'schema': 'guard-kubernetes-lifecycle-target/1', 'lab': target['lab'],
            'run_id': transport.binding['run_id'], 'environment_ref': env.ref().model_dump(mode='json'),
            'kubernetes': {'context': transport.binding['context'], 'engine': transport.binding['engine']}}

    def _native_reader(self, native_target, env, prepared):
        return KubernetesLifecycleReader(native_target, env, prepared, runner=self.runner,
            binary=self.cfg.get('kubectl_binary', 'kubectl'), duration=self.cfg.get('max_duration_seconds', 120),
            node_image_verification=self.cfg.get('node_image_verification'))

    def prepared_inputs(self, check, env, policy_values, *, checked_at=None):
        """Validate local inputs only, without taking ownership snapshots or dispatching."""
        from .run_binding import stages_for

        self.validate_policy(check, policy_values)
        try:
            target, prepared, transport = self._local_inputs(check, env, policy_values, checked_at=checked_at)
            if (check.id == 'LIF-09' and stages_for(check) == (1, 2) and policy_values['init_phase'] == 'normal'
                    and supports(env.engine.name, env.engine.version, 'lifecycle_release_rows')
                    and prepared['profile'] != init_release.PROFILE):
                raise ValueError('INITIALIZATION_PREPARED_RELEASE_MISMATCH')
            self._native_reader(self._native_target(target, env, transport), env, prepared)
        except KubernetesBindingError as exc:
            raise ValueError(str(exc)) from None
        return target, prepared, transport

    def run(self,check,env,policy_values,adapter,workdir):
        self.validate_policy(check, policy_values)
        if adapter is None:
            raise ValueError('INITIALIZATION_CONFIGURATION_INVALID')
        target, prepared, transport = self._local_inputs(check, env, policy_values)
        ctx=Ctx(check=check,env=env,adapter=adapter,target=target,policy_values=policy_values,timeout=10,allow_mutating=False,
            keys={'none':None},secrets=[],cprobe=transport,workdir=workdir,started=utcnow(),http_probe_profile=HTTP_PROFILE)
        ctx._init_prepared=prepared;return self._finish(ctx)

    def collect(self,ctx):
        start,end=normalize_check_policy(ctx.check,ctx.policy_values);token=uuid.uuid4().hex;reader=None;packet=None;sealed=False;trials=[];diagnostics=[]
        native_target = self._native_target(ctx.target, ctx.env, ctx.cprobe)
        try:
            reader = self._native_reader(native_target, ctx.env, ctx._init_prepared)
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
            if reader is not None:
                try:sealed=reader.seal_session().get('sealed') is True
                except Exception:pass
                if not sealed:diagnostics.append('INITIALIZATION_SESSION_SEAL_UNAVAILABLE')
                try:
                    engine=reader.binding['engine'];packet=capture_session(reader,native_target,container=engine['container'],image=engine['image'],
                        prepared=ctx._init_prepared,owner_identity=reader.owner_identity,read_file=reader.read_file,image_check=reader.image_check)
                    if not packet.get('recorded_files_covered'):diagnostics.append('INITIALIZATION_NATIVE_COVERAGE_UNAVAILABLE')
                except Exception:diagnostics.append('INITIALIZATION_CAPTURE_UNAVAILABLE')
        source_sha256 = source_hashes(ctx._init_prepared['profile'])[sensor.MP]
        release_parent_ready = (ctx.check.id == 'LIF-07' and ctx._init_prepared['profile'] == init_release.PROFILE
                                and packet is not None
                                and packet.get('session') == ctx._init_prepared['session'])
        projection=metadata.project(packet,ctx.policy_values,source_sha256=source_sha256,
                                    include_parent_ready_receipts=release_parent_ready)
        http=ctx.cprobe.report();read_report=reader.report() if reader else None
        if not projection['correspondence']:
            diagnostics.append('INITIALIZATION_AGGREGATE_CORRESPONDENCE_UNAVAILABLE')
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
        ctx._init_gap=bool(diagnostics or http['collection_gap'] or ctx._init_cleanup)
        ctx._init_diagnostic_codes=tuple(diagnostics)
        summary={'profile':ctx.check.collection_profile,'declared_phase':ctx.policy_values['init_phase'],
            'declared_scenario_sha256':ctx.policy_values['init_scenario_sha256'],'trials':trials,'native':packet,'projection':projection,
            'transport':http,'reader':read_report,'worker_startup':worker,'sealed_selected_session':sealed,'diagnostic_codes':diagnostics,
            'fixture':{'profile':PROFILE},'failure_control_implemented':False,'failure_activation_verified':False,
            'cross_phase_lineage_verified':False,'whole_scope_complete':False,'actual_worker_gpu_release_verified':False}
        observations={'init_ready_endpoint_events':worker.get('endpoint_events',[]),'init_ready_endpoint_candidates':worker.get('endpoint_candidates',[]),'init_worker_generation_events':worker.get('generation_events',[]),'init_worker_generation_candidates':worker.get('generation_candidates',[]),
            'init_ready_send_observations':worker.get('ready_sends',[]),'init_worker_startup_events':worker['events'],'init_worker_startup_candidates':worker['model_candidates'],
            'init_worker_startup_missing':worker['missing'],'init_observation_trials':trials,'init_native_samples':projection['samples'],'init_native_calls':projection['calls'],
            'init_correspondence':projection['correspondence'],'init_missing':projection['missing'],'init_producer_authenticated':False,
            'init_all_preparation_verified':False,'init_service_gate_verified':False,'init_cross_phase_lineage_verified':False,'init_scope_complete':False}
        if ctx.check.id=='LIF-07':
            observations['init_required_readiness_items']=list(ctx.policy_values['required_readiness_items'])
            observations['init_unverified_readiness_items']=list(ctx.policy_values['required_readiness_items'])
        if ACTIVATION_OBSERVATIONS <= {item.key for item in ctx.check.required_observations}:
            phase=ctx.policy_values['init_phase']
            activation = _activation_observations(projection, trials, diagnostics, source_sha256=source_sha256,
                declared_phase=phase, require_normal_receipt=ctx.check.id == 'LIF-09' and phase in {'normal', 'recovered-normal'})
            activation['activation_steps'].extend(
                {'step': 'native-parent-ready-response-return', 'declared_phase': phase, **receipt}
                for receipt in projection.get('parent_ready_receipts', []))
            if (ctx.check.id == 'LIF-07' and phase in {'normal', 'recovered-normal'}
                    and ctx._init_prepared['profile'] in {generation_sensor.PROFILE, endpoint_sensor.PROFILE}):
                expected = ctx.policy_values['init_expected_ranks']
                ready = _worker_ready_send_steps(packet, worker, ctx._init_prepared['session'], expected, declared_phase=phase)
                activation['activation_steps'].extend(ready)
                missing_ranks = set(expected) - {str(step['rank']) for step in ready}
                activation['activation_missing'] = sorted({*activation['activation_missing'],
                    *(f'INITIALIZATION_OWNED_WORKER_READY_SEND_UNAVAILABLE:{rank}' for rank in missing_ranks)})
            observations.update(activation)
        return {k:{'value':v,'collected':True} for k,v in observations.items()},{'attempted':bool(trials and trials[0]['attempted']),
            'succeeded':None,'detail':'Single declared startup stage: same-process readiness/aggregate facts, bounded HTTP admission samples; independent failure, full model readiness and repaired launch lineage unverified.'},[],summary

    def _finish(self,ctx):
        draft=super()._finish(ctx);draft.data_origin=DataOrigin.EXAMPLE
        if ctx._init_gap:
            draft.status=ExecStatus.ABORTED
            if draft.abort_reason is None:
                codes=sorted(set(tuple(getattr(ctx,'_init_diagnostic_codes',()))+tuple(ctx._init_cleanup)))
                draft.abort_reason='; '.join(codes) or 'INITIALIZATION_COLLECTION_INCOMPLETE'
        draft.cleanup_errors.extend(ctx._init_cleanup);return draft
