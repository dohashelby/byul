"""Record input identities on the owned normal workload without changing them."""

from pathlib import Path

from guard.adapters.engine_provider import get_provider
from guard.collectors.file import load_bounded_json
from guard.collectors.installed_sources import capture
from guard.collectors.owned_profiler import collect
from guard.configuration import SUPPLY_INPUT_SNAPSHOT_CHECKS, SUPPLY_INPUT_SNAPSHOT_OPTION
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP, REQUEST_BINDING_PROFILE
from .base import DraftArtifact, EvidenceDraft, record_origin_ceiling
from .observation_contract import fingerprint
from .kubernetes_candidate_supply_load import KubernetesCandidateSupplyLoadExecutor


MISSING = {
    "SUP-05": ["effective_parser_consumption", "change_and_refusal", "worker_file_correspondence"],
    "SUP-09": ["actual_class_import_and_selection", "remote_code_enforcement"],
    "SUP-11": ["effective_sys_flags", "other_interpreter_modes", "dynamic_import_enforcement"],
}
COLLECTOR_CODES = frozenset({'OWNED_OBSERVER_SOURCE_BEFORE_UNVERIFIED','OWNED_OBSERVER_READER_UNAVAILABLE',
    'OWNED_OBSERVER_RECORD_INVALID','OWNED_OBSERVER_SOURCE_AFTER_UNVERIFIED','OWNED_OBSERVER_TRANSPORT_INCOMPLETE',
    'PROFILER_RECORD_FILE_CHANGED','PROFILER_RECORD_INVENTORY_CHANGED',
    'PROFILER_RECORD_INVENTORY_UNVERIFIED','PROFILER_RECORD_NOT_CLOSED',
    'KUBERNETES_COMMAND_DEADLINE_EXHAUSTED','KUBERNETES_COMMAND_TIMED_OUT',
    'KUBERNETES_COMMAND_CAPTURE_INCOMPLETE','KUBERNETES_COMMAND_FAILED'})
FAILURES = (KubernetesBindingError, OSError, KeyError, TypeError, ValueError, RuntimeError, AttributeError)
REJECTION_CODES = frozenset({'OWNED_PROFILER_COLLECTION_STRATEGY_UNVERIFIED',
    'OWNED_PROFILER_INSTALLED_SOURCE_UNVERIFIED','OWNED_PROFILER_ASSET_BINDING_UNVERIFIED',
    'PROFILER_RECORD_CAPTURE_UNVERIFIED','SUPPLY_INPUT_SNAPSHOT_PACKET_INVALID',
    'SUPPLY_INPUT_SNAPSHOT_PROCESS_UNVERIFIED','SUPPLY_INPUT_SNAPSHOT_CONFIG_UNVERIFIED',
    'SUPPLY_INPUT_SNAPSHOT_MOUNT_UNVERIFIED','SUPPLY_INPUT_SNAPSHOT_MODEL_SOURCE_UNVERIFIED',
    'SUPPLY_INPUT_SNAPSHOT_MODEL_SOURCE_BINDING_CHANGED','SUPPLY_INPUT_SNAPSHOT_OPTIONAL_BINDING_CHANGED',
    'SUPPLY_INPUT_SNAPSHOT_STARTUP_PREPARED_CHANGED','SUPPLY_INPUT_SNAPSHOT_FINAL_BINDING_CHANGED',
    'SUPPLY_INPUT_OPTIONAL_ANALYSIS_INVALID','SUPPLY_INPUT_READER_PARENT_TRANSPORT_UNVERIFIED',
    'SGLANG_PROFILE_PARENT_BINDING_UNVERIFIED','SGLANG_PROFILE_PARENT_SOURCES_UNVERIFIED',
    'SGLANG_PROFILE_PARENT_COLLECTION_UNVERIFIED','SGLANG_PROFILE_PARENT_PROCESS_UNVERIFIED'})


class KubernetesSupplyInputSnapshotExecutor:
    name = "supply_boot"
    version = "0.1.0+k8s-supply-input-snapshot"

    def __init__(self, cfg, *, runner=None, environ=None, expected_target_sha256=None):
        self.cfg, self.runner, self.expected_target = cfg, runner, expected_target_sha256

    def validate_policy(self, check, values):
        if (check.id not in SUPPLY_INPUT_SNAPSHOT_CHECKS or check.executor != self.name
                or check.policy_params or type(values) is not dict or values
                or type(self.cfg) is not dict or self.cfg.get(SUPPLY_INPUT_SNAPSHOT_OPTION) is not True
                or set(self.cfg) - {SUPPLY_INPUT_SNAPSHOT_OPTION, "target", "kubectl_binary", "prepared", "max_duration_seconds", "observe_source_consumption"}
                or 'observe_source_consumption' in self.cfg and (
                    self.cfg['observe_source_consumption'] is not True or 'prepared' not in self.cfg)
                or 'prepared' in self.cfg and (type(self.cfg['prepared']) is not str or not self.cfg['prepared'])
                or type(self.cfg.get("target")) is not str or not self.cfg["target"]):
            raise ValueError("SUPPLY_INPUT_SNAPSHOT_SCOPE_INVALID")

    def prepared_declaration(self, check, env, values):
        self.validate_policy(check, values)
        strategy = get_provider(env.engine.name).evidence_contract("normal_supply_input_snapshot", env, check.id)
        if strategy is None:
            raise ValueError("SUPPLY_INPUT_SNAPSHOT_PROFILE_UNAVAILABLE")
        if 'prepared' in self.cfg:
            prepared = KubernetesCandidateSupplyLoadExecutor._prepared(self)
            strategy['startup_collection'] = strategy['startup_inputs']['collection'](prepared)
            strategy['startup_prepared_sha256'] = sha256_hex(canonical_json(prepared))
            if self.cfg.get('observe_source_consumption') is True:
                strategy['consumption_collection'] = strategy['startup_inputs']['consumption_collection'](prepared)
                if 'reader_collection' in strategy['startup_inputs']:
                    strategy['reader_parent_collection'] = strategy['startup_inputs']['reader_collection'](prepared)
        return strategy

    def target_inputs(self, env, strategy, *, runtime=False):
        target = load_bounded_json(self.cfg["target"])
        transport = KubernetesHTTP(target, env, duration=self.cfg.get('max_duration_seconds',
            150 if 'prepared' in self.cfg else 60), runner=self.runner, profile=REQUEST_BINDING_PROFILE,
                                   binary=self.cfg.get("kubectl_binary", "kubectl"))
        launch = target["comparison_config"]["launch"]
        expected = launch.get("model_config_input")
        if (target.get("lab") is not False or not env.hash_ok()
                or (runtime and self.expected_target != transport.target_sha256)
                or transport.model_mapping.get("container_mount") != "/models"
                or expected != {"inventory_sha256": env.model.inventory_sha256, **strategy["config"]}):
            raise ValueError("SUPPLY_INPUT_SNAPSHOT_TARGET_UNVERIFIED")
        strategy["verify_launch"](target, {"command": target["engine"]["command"], "args": launch["argv"]},
                                  declaration_only=True)
        return target, transport

    @staticmethod
    def _owned_launch(target, transport, strategy):
        pod = transport._verify(capture_snapshot=True)["engine"]
        spec = pod["spec"]
        engine, = [row for row in spec["containers"] if row["name"] == transport.binding["engine"]["container"]]
        strategy["verify_launch"](target, engine)
        mount, = [row for row in engine.get("volumeMounts", []) if row.get("mountPath") == "/models"]
        volume, = [row for row in spec["volumes"] if row.get("name") == mount["name"]]
        if (spec.get("shareProcessNamespace", False) is not False
                or mount.get("readOnly") is not True or {"subPath", "subPathExpr"} & mount.keys()
                or volume.get("hostPath") != {"path": transport.model_mapping["host_snapshot"], "type": "Directory"}
                or any(row.get("mountPath", "").startswith("/models/") for row in engine["volumeMounts"])):
            raise ValueError("SUPPLY_INPUT_SNAPSHOT_MOUNT_UNVERIFIED")

    @staticmethod
    def _project(packet, check_id, target, strategy):
        if (type(packet) is not dict or packet.keys() != {"schema", "value"}
                or packet["schema"] != "guard-sglang-supply-input-snapshot/1" or type(packet["value"]) is not dict):
            raise ValueError("SUPPLY_INPUT_SNAPSHOT_PACKET_INVALID")
        value = packet["value"]
        if check_id == "SUP-11":
            args = [*strategy["command"][1:], *target["comparison_config"]["launch"]["argv"]]
            expected = sha256_hex(b"\0".join(arg.encode() for arg in args))
            if (value.keys() != {"first_argument_is_python3", "argument_list_sha256", "start_ticks",
                                 "executable_sha256", "pid_namespace"}
                    or value["first_argument_is_python3"] is not True or value["argument_list_sha256"] != expected
                    or not fingerprint(value["executable_sha256"])
                    or any(type(value[key]) is not int or value[key] <= 0 for key in ("start_ticks", "pid_namespace"))):
                raise ValueError("SUPPLY_INPUT_SNAPSHOT_PROCESS_UNVERIFIED")
        elif (value.keys() != {"bytes", "sha256", "expected_architecture", "auto_map_present"}
                or value["expected_architecture"] is not True or type(value["auto_map_present"]) is not bool
                or any(value[key] != expected for key, expected in strategy["config"].items())):
            raise ValueError("SUPPLY_INPUT_SNAPSHOT_CONFIG_UNVERIFIED")
        return value

    def _prepared_stable(self,strategy):
        if 'startup_prepared_sha256' in strategy and sha256_hex(canonical_json(
                KubernetesCandidateSupplyLoadExecutor._prepared(self)))!=strategy['startup_prepared_sha256']:
            raise ValueError('SUPPLY_INPUT_SNAPSHOT_STARTUP_PREPARED_CHANGED')

    @staticmethod
    def sglang_reuse_b_failure_detail(error):
        # Exact known types only: never render an exception, arbitrary subclass
        # name, errno message, filename or unknown arguments into the artifact.
        category='other'
        for kind,label in ((KubernetesBindingError,'binding_or_transport'),(PermissionError,'permission'),
                (OSError,'io'),(ValueError,'validation'),(TypeError,'type'),(KeyError,'key'),
                (RuntimeError,'runtime'),(AttributeError,'attribute')):
            if type(error) is kind:
                category=label;break
        code=None
        if category!='other' and len(error.args)==1 and type(error.args[0]) is str and error.args[0] in REJECTION_CODES:
            code=error.args[0]
        return {'failure_category':category,'rejection_code':code}


    def _supplemental(self,transport,target,strategy,*,component,binding_sha256,diagnostics,env=None):
        stage=component+'_collection';codes=[];capture_value=None
        try:
            capture_value=collect(transport,strategy[component+'_collection'],target=target,
                target_sha256=transport.target_sha256,kind='initialization' if component=='startup' else 'supply',diagnostics=codes)
            stage=component+'_binding'
            if capture_value['binding_sha256']!=binding_sha256:
                raise ValueError('SUPPLY_INPUT_SNAPSHOT_OPTIONAL_BINDING_CHANGED')
            stage=component+'_prepared'
            self._prepared_stable(strategy)
            stage=component+'_analysis'
            analyzer='analyze' if component=='startup' else 'analyze_consumption'
            reader_capture = None
            reader_gap = None
            reader_diagnostic = None
            if component == 'consumption' and 'reader_parent_collection' in strategy:
                reader_stage='reader_parent_setup';reader_codes=[]
                try:
                    reader = KubernetesHTTP(target, env, duration=45, runner=self.runner, profile=REQUEST_BINDING_PROFILE,
                                            binary=self.cfg.get('kubectl_binary', 'kubectl'))
                    reader_stage='reader_parent_collection'
                    raw = collect(reader, strategy['reader_parent_collection'], target=target,
                                  target_sha256=transport.target_sha256, kind='supply',diagnostics=reader_codes)
                    reader_stage='reader_parent_binding'
                    report = reader.report()
                    if reader.target_sha256 != transport.target_sha256 or raw['binding_sha256'] != binding_sha256:
                        raise ValueError('SUPPLY_INPUT_SNAPSHOT_OPTIONAL_BINDING_CHANGED')
                    reader_stage='reader_parent_transport'
                    if report['collection_gap'] or report['cleanup_errors']:
                        raise ValueError('SUPPLY_INPUT_READER_PARENT_TRANSPORT_UNVERIFIED')
                    reader_stage='reader_parent_prepared'
                    self._prepared_stable(strategy)
                    reader_capture = raw
                except FAILURES as reader_error:
                    reader_gap = 'supply_profile_parent_reader_unverified'
                    reader_diagnostic={'stage':reader_stage,'code':reader_gap,'capture_retained':False,
                        'collector_diagnostics':[code for code in reader_codes if type(code) is str and code in COLLECTOR_CODES],
                        **self.sglang_reuse_b_failure_detail(reader_error)}
            extra = {'reader_capture': reader_capture} if reader_capture is not None else {}
            value=strategy['startup_inputs'][analyzer](capture_value,transport.target_sha256,**extra)
            if (type(value) is not dict or type(value.get('gaps')) is not list
                    or any(type(code) is not str for code in value['gaps'])
                    or value.get('whole_scope_complete') is not False):
                raise ValueError('SUPPLY_INPUT_OPTIONAL_ANALYSIS_INVALID')
            if reader_gap is not None:
                # Preserve independent verified consumer facts, but explicitly
                # carry the missing parent into the existing product gap list.
                value={**value,'gaps':sorted(set(value['gaps'])|{reader_gap})}
            return {'startup_inputs' if component=='startup' else 'source_consumption':value,
                'startup_capture' if component=='startup' else 'source_consumption_capture':capture_value,
                **({'source_consumption_reader_capture': reader_capture} if reader_capture is not None else {}),
                **({'source_consumption_reader_gap': reader_gap,
                    'source_consumption_reader_diagnostic':reader_diagnostic} if reader_gap is not None else {})},False
        except FAILURES as error:
            safe_codes=[code for code in codes if type(code) is str and code in COLLECTOR_CODES]
            detail=None
            classifier=strategy['startup_inputs'].get('partial_failure')
            if callable(classifier):
                try:detail=classifier(error,capture_value,transport.target_sha256,stage=stage,collector_diagnostics=safe_codes)
                except FAILURES:pass
            expected={'reason','collection_retained'}
            if type(detail) is dict and detail.get('reason')=='process_scope_incomplete':
                expected|={'sealed_observer_files_collected','all_current_process_contexts_verified','unverified_process_recordings','collection_gaps'}
            partial=(type(detail) is dict and set(detail)==expected and detail.get('collection_retained') is False
                and detail.get('reason') in {'closed_recording_unavailable','process_scope_incomplete'}
                and (detail['reason']!='process_scope_incomplete' or (
                    detail['sealed_observer_files_collected'] is True and detail['all_current_process_contexts_verified'] is False
                    and type(detail['unverified_process_recordings']) is int and 1<=detail['unverified_process_recordings']<=16
                    and type(detail['collection_gaps']) is list and len(detail['collection_gaps'])<=16
                    and all(type(code) is str and code.isascii() and len(code)<=96 for code in detail['collection_gaps']))))
            diagnostics.append({'stage':stage,'code':'SUPPLY_INPUT_'+stage.upper()+'_UNVERIFIED',
                'collector_diagnostics':safe_codes,'partial':detail if partial else None,
                **self.sglang_reuse_b_failure_detail(error)})
            return {},not partial

    def run(self, check, env, values, adapter, workdir):
        strategy = self.prepared_declaration(check, env, values)
        target, transport = self.target_inputs(env, strategy, runtime=True)
        started, diagnostic, observed = utcnow(), None, None
        independent=supplemental=None;stage_diagnostics=[];stage='target_before';hard_failure=False;binding=None
        try:
            self._owned_launch(target, transport, strategy)
            binding=transport.report()['binding_sha256']
            engine = transport.binding["engine"]
            stage='input_reader'
            packet = transport._call([f"--namespace={engine['namespace']}", "exec", engine["pod"],
                f"--container={engine['container']}", "--", "python3", "-I", "-S", "-B", "-c", strategy["reader"]],
                cap=4096, budget=10)
            stage='input_projection'
            value = self._project(packet, check.id, target, strategy)
            observed = {"input": value}
            if check.id == "SUP-09":
                stage='model_source'
                profile = strategy["source_profile"]
                captured = capture(transport, profile, target_sha256=transport.target_sha256)
                assessment = strategy["assess_inventory"](captured["inventory"], profile)
                if not assessment["source_groups"]["selected_model"]["source_bytes_match"]:
                    raise ValueError("SUPPLY_INPUT_SNAPSHOT_MODEL_SOURCE_UNVERIFIED")
                if captured['binding_sha256']!=binding:
                    raise ValueError('SUPPLY_INPUT_SNAPSHOT_MODEL_SOURCE_BINDING_CHANGED')
                observed["model_source_inventory_sha256"] = captured["inventory_sha256"]
                observed["model_source_assessment"] = assessment
            independent=observed;observed=None;supplemental={}
            for component in ('startup','consumption'):
                if component+'_collection' not in strategy:continue
                value,blocked=self._supplemental(transport,target,strategy,component=component,
                    binding_sha256=binding,diagnostics=stage_diagnostics,env=env)
                supplemental.update(value)
                if blocked:hard_failure=True;break
        except FAILURES as error:
            hard_failure=True
            stage_diagnostics.append({'stage':stage,'code':'SUPPLY_INPUT_'+stage.upper()+'_UNVERIFIED',
                **self.sglang_reuse_b_failure_detail(error)})
        # A partial optional observation never skips the final ownership check.
        if independent is not None:
            stage='target_after'
            try:
                self._owned_launch(target,transport,strategy)
                if transport.report()['binding_sha256']!=binding:
                    raise ValueError('SUPPLY_INPUT_SNAPSHOT_FINAL_BINDING_CHANGED')
                stage='prepared_after'
                self._prepared_stable(strategy)
            except FAILURES as error:
                hard_failure=True
                entry={'stage':stage,'code':'SUPPLY_INPUT_'+stage.upper()+'_UNVERIFIED',
                       **self.sglang_reuse_b_failure_detail(error)}
                detail=getattr(error,'command_diagnostic',None)
                if detail in COLLECTOR_CODES:
                    entry['command_diagnostic']=detail
                stage_diagnostics.append(entry)
        if stage_diagnostics:
            diagnostic = "SUPPLY_INPUT_SNAPSHOT_UNAVAILABLE"
        report = transport.report()
        cleanup = list(report["cleanup_errors"])
        if report["collection_gap"] or cleanup:
            hard_failure=True
            diagnostic = "SUPPLY_INPUT_SNAPSHOT_UNAVAILABLE"
            stage_diagnostics.append({'stage':'transport_after','code':'SUPPLY_INPUT_TRANSPORT_INCOMPLETE'})
        if hard_failure:
            observed=independent=supplemental=None
        elif independent is not None and not stage_diagnostics:
            observed={**independent,**supplemental};independent=supplemental=None
        missing = [*MISSING[check.id], *(["owned_input_snapshot"] if observed is None and independent is None else [])]
        missing.extend(row['code'] for row in stage_diagnostics)
        for row in stage_diagnostics:
            if row.get('partial'):missing.extend(row['partial'].get('collection_gaps',[]))
        if observed is not None and 'startup_inputs' in observed:
            missing.extend(observed['startup_inputs']['gaps'])
            if 'source_consumption' in observed: missing.extend(observed['source_consumption']['gaps'])
        if supplemental:
            for key in ('startup_inputs','source_consumption'):
                if key in supplemental:missing.extend(supplemental[key]['gaps'])
        document = {"target_sha256": transport.target_sha256, "binding_sha256": report["binding_sha256"],
                    "reader_source_sha256": sha256_hex(strategy["reader"].encode()), "observation": observed,
                    "missing": missing, "diagnostic": diagnostic}
        document.update(independent_observation=independent,supplemental_observation=supplemental or None,
            stage_diagnostics=stage_diagnostics,independent_input_preserved=independent is not None)
        artifacts = []
        path = Path(workdir) / "supply_input_snapshot.json"
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(canonical_json(document))
            artifacts.append(DraftArtifact(name=path.name, path=path, collector=f"{self.name}/{self.version}"))
        except OSError:
            cleanup.append("SUPPLY_INPUT_SNAPSHOT_ARTIFACT_UNAVAILABLE")
        collected = (observed is not None or independent is not None) and not cleanup
        return EvidenceDraft(status=ExecStatus.ABORTED if cleanup else ExecStatus.COMPLETED,
            data_origin=record_origin_ceiling(env.data_origin, local_example=(
                transport.process_observation_origin == DataOrigin.EXAMPLE.value)),
            normal_control={"attempted": False, "succeeded": None},
            challenges=[{"step": step, "attempted": False} for step in check.challenge_steps],
            observations={"supply_boot_sessions": {"value": [document] if collected else None, "collected": collected},
                "supply_boot_missing": {"value": missing, "collected": True},
                "supply_boot_complete": {"value": False, "collected": True}},
            config={"target_sha256": transport.target_sha256}, artifacts=artifacts, cleanup_errors=cleanup,
            abort_reason="SUPPLY_INPUT_SNAPSHOT_CAPTURE_INCOMPLETE" if cleanup else None,
            started_at=started, finished_at=utcnow())
