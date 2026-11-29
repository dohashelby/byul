"""준비된 두 기동 세션을 각각 읽어 공급물이 실제로 어떻게 소비됐는지 관측한다.

엔진 생성·변조·재배포·재기동은 하지 않는다. 준비는 실험 절차가 맡고 여기서는 target·prepared만 받는다.
정상과 변경 기동은 세션이 다르므로 시간이 가까워도 합치지 않고, 한쪽 실패가 다른 쪽 사실을 지우지 않는다.
"""
from __future__ import annotations

from pathlib import Path, PurePosixPath

from guard.collectors.file import load_bounded_json
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.bounded import strict_json
from .base import EvidenceDraft
from .kubernetes_lifecycle_capture import KubernetesLifecycleReader, validate_target
from .lifecycle_session import capture_session
from .owned_capture import _FILE_READER, MAX_BYTES
from . import supply_boot_contract as contract

VERSION = "0.1.0"
RECORD_DIRECTORY = "/guard-supply-boot/data/"
CONFIG_KEYS = {"normal", "challenge", "kubectl_binary", "max_duration_seconds"}
NORMAL_FILE_READS_OPTION = "normal_file_reads_only"
NORMAL_FILE_READS_PROFILE = "owned-normal-model-file-reads/1"
_PREPARATION_RECEIPT = "preparation_receipt"
_MODEL_ROOT = "/models"
_REFERENCE_KEY = "supply_normal_reference_manifest_sha256"
_NORMAL_BINDING_KEYS = {"supply_environment_sha256", "supply_normal_target_sha256",
                        "supply_normal_prepared_sha256", _REFERENCE_KEY,
                        "supply_validity_start", "supply_validity_end"}


def record_path(session):
    return RECORD_DIRECTORY + session + "/boot-record.json"


def _record_location(role_input, env):
    target, prepared, _ = role_input
    try:
        owner = validate_target(target, env)["engine"]
    except ValueError:
        # Leave the ordinary per-role preflight to record the invalid target.
        return None
    return owner["namespace_uid"], owner["pod_uid"], owner["container_id"], record_path(prepared["session"])


def _normal_boot_record_custody(raw, provenance):
    """Identify the bytes and owner of the observed normal boot-record file."""
    owner, file_identity = provenance.get("owner"), provenance.get("file_identity")
    size, digest = provenance.get("bytes"), provenance.get("capture_sha256")
    if (type(owner) is not dict or not owner or type(file_identity) is not dict
            or type(size) is not int or size != len(raw) or file_identity.get("size") != size
            or digest != sha256_hex(raw)):
        return None
    return {"file_sha256": digest, "file_bytes": size,
            "owner_sha256": sha256_hex(canonical_json(owner)),
            "file_identity_sha256": sha256_hex(canonical_json(file_identity))}


def _read_projection(captured, prepared, digest, prepared_sha256, analysis, *, verified_recordings=None):
    native = contract.native_consumption(analysis)
    native["source_binding"] = {"session": prepared["session"], "target_sha256": digest,
                                "prepared_sha256": prepared_sha256, "declared_scope": analysis["declared_scope"]}
    for projection, candidate in zip(native["rows"], analysis["candidates"], strict=True):
        recording = candidate["recording"]
        if verified_recordings is not None and recording not in verified_recordings:
            continue
        source = captured["recordings"][recording]["capture"]["provenance"]
        projection["source_binding"] = {"recording_sha256": source["capture_sha256"],
            "recording_owner_binding_verified": source["owner_binding_verified"],
            "process_start_ticks": candidate["start_ticks"], "root_event": candidate["root_event"],
            "source_events": candidate["source_events"], "hash_status": candidate["hash_status"],
            "reference_sha256": candidate["reference_sha256"],
            "read_return_sha256": candidate["read_return_bytes_sha256"]}
        if "loader_iterator_observation_sha256" in candidate:
            binding = projection["source_binding"]
            binding["open_event"] = binding.pop("root_event")
            binding.update({key: candidate[key] for key in ("loader_iterator_observation_sha256",
                                                             "loader_call_sha256", "model_object_sha256")})
    return native


def _normal_recording_custody(captured):
    from guard.adapters.vllm_file_read_sensor import MAX_BYTES, fingerprint

    receipts = {}
    for number, recording in enumerate(captured["recordings"]):
        capture = recording["capture"]
        if (capture is None or capture.get("process_context_verified") is not True
                or recording.get("session_owner_match") is not True
                or recording.get("listed_file_identity_match") is not True):
            continue
        provenance, summary = capture.get("provenance") or {}, capture.get("summary") or {}
        capture_sha = provenance.get("capture_sha256")
        size = provenance.get("bytes")
        if (provenance.get("owner_binding_verified") is not True or summary.get("recording_closed") is not True
                or summary.get("discarded_tail_bytes") != 0 or not fingerprint(capture_sha)
                or type(size) is not int or not 0 < size <= MAX_BYTES):
            continue
        receipts[number] = {"recording": number, "recording_sha256": capture_sha, "bytes": size,
                            "image_digest_verified": capture.get("image_digest_verified") is True}
    return receipts


def _qualified_normal_reads(analysis, prepared, verified_recordings):
    candidates = [row for row in analysis["candidates"] if (
        row["declared_reference_comparison_observed"] and row["recording_closed"]
        and row["path_fd_metadata_match_observed"] and row["close_observed"]
        and row["recording"] in verified_recordings)]
    declared = {row["normalized_path_sha256"] for row in prepared["model_read_scope"]["files"]}
    unread = declared - {row["normalized_path_sha256"] for row in candidates}
    missing = analysis["missing"]
    if unread:
        missing = sorted({*missing, "declared_scope_file_read_candidates_unavailable"})
    return {**analysis, "candidates": candidates, "groups": [{"declared_paths_without_candidate_count": len(unread)}],
            "unjoined_read_count": analysis["unjoined_read_count"] + len(analysis["candidates"]) - len(candidates),
            "missing": missing}


def _sup16_approved_normal_scope(target, env, prepared):
    from guard.adapters.vllm_lifecycle_catalog import approved_file_read
    from guard.collectors.model_read_scope import validate_binding

    if not approved_file_read(prepared["profile"]):
        return False
    validate_binding(prepared, env, target)
    return True


def _approved_read_gap_recordings(captured):
    """Retain verified recording digests even when no approved file reads were recorded."""
    from guard.adapters.vllm_approved_file_read_composition import EVENT

    diagnostics = []
    for recording in captured["recordings"]:
        capture = recording["capture"]
        provenance = capture["provenance"]
        if (capture["process_context_verified"] is not True or recording["session_owner_match"] is not True
                or recording["listed_file_identity_match"] is not True
                or provenance["owner_binding_verified"] is not True
                or capture["summary"]["recording_closed"] is not True
                or capture["summary"]["discarded_tail_bytes"] != 0):
            continue
        phases = [row["payload"]["phase"] for row in capture["records"] if row["event"] == EVENT]
        diagnostics.append({"recording_sha256": provenance["capture_sha256"],
                            "file_read_event_count": len(phases), "open_raise_count": phases.count("OPEN_RAISE")})
    return diagnostics


def _normal_validity(values):
    from guard.adapters.vllm_file_read_sensor import fingerprint
    from .rank_failure_contract import stamp

    if (type(values) is not dict or set(values) != _NORMAL_BINDING_KEYS
            or any(not fingerprint(values[key]) for key in _NORMAL_BINDING_KEYS if key.endswith("_sha256"))):
        raise ValueError("SUPPLY_BOOT_NORMAL_BINDING_INVALID")
    start, end = stamp(values["supply_validity_start"]), stamp(values["supply_validity_end"])
    if not 0 < (end - start).total_seconds() <= 3600:
        raise ValueError("SUPPLY_BOOT_NORMAL_BINDING_INVALID")
    return start, end


def _approved_reference(path, expected_sha256, env, target, prepared):
    from guard.adapters import vllm_file_read_sensor as sensor
    from guard.collectors.model_manifest import _load_manifest
    from guard.collectors.model_read_scope import validate_binding

    validate_binding(prepared, env, target)
    raw = sensor.dependency(path, expected_sha256)
    manifest = _load_manifest(strict_json(raw, limit=sensor.MAX_SCOPE_BYTES), None)
    if (manifest.get("schema") != "guard.model-manifest/1" or manifest.get("model_id") != env.model.id
            or manifest["inventory_sha256"] != env.model.inventory_sha256):
        raise ValueError("SUPPLY_BOOT_NORMAL_REFERENCE_MISMATCH")
    files = []
    for row in manifest["files"]:
        if not row["path"].endswith(".safetensors"):
            continue
        if (row["path"] != PurePosixPath(row["path"]).as_posix() or "\x00" in row["path"]
                or type(row["bytes"]) is not int or not 0 < row["bytes"] <= sensor.MAX_HASH_BYTES):
            raise ValueError("SUPPLY_BOOT_NORMAL_REFERENCE_MISMATCH")
        files.append({"normalized_path_sha256": sha256_hex(str(PurePosixPath(_MODEL_ROOT) / row["path"]).encode()),
                      "reference_sha256": row["sha256"], "bytes": row["bytes"]})
    scope = prepared["model_read_scope"]
    if (not files or scope["files"] != files or scope["manifest_bytes_sha256"] != expected_sha256
            or scope["nonsecret_model_weights"] is not True or scope["hash_model_bytes"] is not True
            or scope["max_hash_bytes"] < max(row["bytes"] for row in files)
            or scope["data_origin"] != ("EXAMPLE" if env.data_origin == DataOrigin.EXAMPLE else "DECLARED")):
        raise ValueError("SUPPLY_BOOT_NORMAL_REFERENCE_MISMATCH")


def _model_mount(snapshot):
    spec = snapshot["pod"]["spec"]
    container, = spec["containers"]
    mount, = [row for row in container["volumeMounts"] if row.get("mountPath") == _MODEL_ROOT]
    if mount.get("readOnly") is not True or any(mount.get(key) for key in ("subPath", "subPathExpr", "mountPropagation")):
        raise ValueError("SUPPLY_BOOT_NORMAL_MODEL_MOUNT_UNVERIFIED")
    root = PurePosixPath(_MODEL_ROOT)
    for other in container["volumeMounts"]:
        if other is mount:
            continue
        path = PurePosixPath(other["mountPath"])
        if (path.root != "/" or ".." in path.parts or path.is_relative_to(root) or root.is_relative_to(path)):
            raise ValueError("SUPPLY_BOOT_NORMAL_MODEL_MOUNT_UNVERIFIED")
    volume, = [row for row in spec["volumes"] if row["name"] == mount["name"]]
    return mount, volume


def _model_mount_sha256(mount, volume):
    return sha256_hex(canonical_json({"mount": mount, "volume": volume}))


class SupplyBootReader(KubernetesLifecycleReader):
    """기존 native 수집에 이 세션의 boot-record.json 읽기 한 개만 더한다."""

    def _program(self, container, argv, max_bytes):
        if (container == self.binding["engine"]["container"] and type(argv) is list
                and argv == ["python3", "-c", _FILE_READER, record_path(self.session), str(MAX_BYTES)] and max_bytes == 2 * MAX_BYTES):
            return "file"
        return super()._program(container, argv, max_bytes)


class KubernetesSupplyBootExecutor:
    name = "supply_boot"
    version = VERSION

    def __init__(self, cfg, *, runner=None, environ=None, expected_target_sha256=None,
                 expected_prepared_sha256_by_role=None):
        self.cfg, self.runner, self.expected_target = cfg, runner, expected_target_sha256
        if expected_prepared_sha256_by_role is not None and (
                type(expected_prepared_sha256_by_role) is not dict
                or set(expected_prepared_sha256_by_role) != set(contract.ROLES)
                or any(type(value) is not str or len(value) != 64 or any(c not in '0123456789abcdef' for c in value)
                       for value in expected_prepared_sha256_by_role.values())):
            raise ValueError('SUPPLY_BOOT_PREPARED_PINS_INVALID')
        self.expected_prepared_sha256_by_role = dict(expected_prepared_sha256_by_role or {})
        if cfg.get(NORMAL_FILE_READS_OPTION) is True:
            self.version = "0.1.0+k8s-normal-model-file-reads"

    def validate_policy(self, check, values):
        if check.id not in contract.CHECK_PROFILES or getattr(check, "collection_profile", None) != contract.CHECK_PROFILES[check.id]:
            raise ValueError("SUPPLY_BOOT_PROFILE_UNSUPPORTED")
        if self.expected_prepared_sha256_by_role and check.id not in {'SUP-15', 'SUP-16'}:
            raise ValueError('SUPPLY_BOOT_PREPARED_PINS_INVALID')
        if NORMAL_FILE_READS_OPTION in self.cfg:
            self.validate_configuration(check)
            _normal_validity(values)
            return
        if _PREPARATION_RECEIPT in self.cfg:
            raise ValueError("SUPPLY_BOOT_NORMAL_CONFIGURATION_INVALID")
        contract.normalize_policy(check.id, values)
        if check.id == "SUP-05" and any(
                values[f"supply_normal_{kind}_sha256"] == values[f"supply_challenge_{kind}_sha256"]
                for kind in ("target", "prepared")):
            raise ValueError("SUPPLY_BOOT_DISTINCT_ROLE_INPUTS_REQUIRED")

    def validate_configuration(self, check):
        if NORMAL_FILE_READS_OPTION not in self.cfg:
            return
        section = self.cfg.get("normal")
        if (self.cfg[NORMAL_FILE_READS_OPTION] is not True or check.id != "SUP-05" or check.executor != self.name
                or set(self.cfg) - ((CONFIG_KEYS - {"challenge"}) | {NORMAL_FILE_READS_OPTION, _PREPARATION_RECEIPT})
                or type(section) is not dict or set(section) != {"target", "prepared", "reference_manifest"}
                or any(type(path) is not str or not path for path in section.values())):
            raise ValueError("SUPPLY_BOOT_NORMAL_CONFIGURATION_INVALID")
        if _PREPARATION_RECEIPT in self.cfg:
            from guard.configuration import validate_sup05_preparation_receipt

            validate_sup05_preparation_receipt(self.cfg[_PREPARATION_RECEIPT])

    def keys(self):
        return {}

    def _load(self, env, values, role):
        from guard.collectors.lifecycle import load_prepared
        section = self.cfg[role]
        if (type(section) is not dict or set(section) - {"target", "prepared", "worker_shard_input"}
                or not {"target", "prepared"} <= set(section)):
            raise ValueError
        target = load_bounded_json(section["target"])
        expected_prepared = self.expected_prepared_sha256_by_role.get(role)
        prepared = (load_prepared(section['prepared'], expected_sha256=expected_prepared)
                    if expected_prepared is not None else load_prepared(section['prepared']))
        digest = sha256_hex(canonical_json(target))
        if (digest != values[f"supply_{role}_target_sha256"] or target.get("lab") is not True
                or sha256_hex(canonical_json(prepared)) != values[f"supply_{role}_prepared_sha256"]):
            raise ValueError
        return target, prepared, digest

    def _load_available(self, env, values, role):
        try:
            return self._load(env, values, role)
        except (KeyError, TypeError, ValueError, OSError, RuntimeError):
            return None

    def _validate_paired_configuration(self, env, values):
        if (set(self.cfg) - CONFIG_KEYS or set(contract.ROLES) - set(self.cfg)
                or env.ref().sha256 != values['supply_environment_sha256']):
            raise ValueError('SUPPLY_BOOT_CONFIGURATION_INVALID')

    def sup15_prepared_roles(self, env, values, *, require_complete=False):
        """Check bound role files locally. Readiness requires both; runtime can keep an available role."""
        return self._prepared_roles(env, values, require_complete=require_complete, distinct_locations=True)

    def prepared_supply_roles(self, check, env, values):
        """Validate both local declarations without contacting owners or reading live boot records."""
        if check.executor != self.name or NORMAL_FILE_READS_OPTION in self.cfg:
            raise ValueError('SUPPLY_BOOT_PROFILE_UNSUPPORTED')
        self.validate_policy(check, values)
        required = {'target', 'prepared'}
        allowed = required | {'worker_shard_input'} if check.id == 'SUP-06' else required
        for role in contract.ROLES:
            section = self.cfg.get(role)
            if type(section) is not dict or not required <= set(section) <= allowed:
                raise ValueError('SUPPLY_BOOT_INPUT_UNAVAILABLE')
        approval_key = {"PLT-03": "supply_allowed_objects", "PLT-05": "supply_allowed_identities"}.get(check.id)
        if approval_key is not None and env.data_origin != DataOrigin.EXAMPLE and self.runner is None:
            from .run_binding import stages_for

            # Prepare a current bound run only if some policy value can match an actual record fingerprint.
            if {1, 3}.issubset(stages_for(check)) and not any(contract._SHA.fullmatch(value) for value in values[approval_key]):
                raise ValueError('SUPPLY_BOOT_APPROVAL_FINGERPRINTS_UNRESOLVED')
        roles = self._prepared_roles(env, values, require_complete=True, distinct_locations=True)
        if check.id == 'SUP-05' and roles['normal'][1]['session'] == roles['challenge'][1]['session']:
            raise ValueError('SUPPLY_BOOT_DISTINCT_ROLE_INPUTS_REQUIRED')
        if check.id == 'SUP-16':
            from guard.adapters import vllm_file_read_sensor

            target, prepared, _ = roles['normal']
            if prepared['profile'] != vllm_file_read_sensor.PROFILE and not _sup16_approved_normal_scope(target, env, prepared):
                raise ValueError('SUPPLY_BOOT_NORMAL_NATIVE_READ_PROFILE_UNSUPPORTED')
            if prepared['model_read_scope']['hash_model_bytes'] is not True:
                raise ValueError('SUPPLY_BOOT_NORMAL_NATIVE_READ_HASH_REQUIRED')
        if check.id == 'SUP-06':
            for role, (target, _, digest) in roles.items():
                if 'worker_shard_input' in self.cfg[role]:
                    try:
                        self._worker_shard_input(env, values, role, target, digest)
                    except (KeyError, TypeError, ValueError, OSError):
                        raise ValueError('B_WORKER_SHARD_INPUT_UNAVAILABLE') from None
        return roles

    def _prepared_roles(self, env, values, *, require_complete, distinct_locations):
        if require_complete:
            self._validate_paired_configuration(env, values)
        roles = {role: self._load_available(env, values, role) for role in contract.ROLES}
        if distinct_locations:
            normal, challenge = (_record_location(roles[role], env) if roles[role] is not None else None
                                 for role in contract.ROLES)
            if normal is not None and normal == challenge:
                # A record replaced between reads cannot supply two separate role sessions.
                raise ValueError('SUPPLY_BOOT_DISTINCT_ROLE_INPUTS_REQUIRED')
            if require_complete and (normal is None or challenge is None):
                raise ValueError('SUPPLY_BOOT_INPUT_UNAVAILABLE')
        if require_complete:
            if any(value is None for value in roles.values()):
                raise ValueError('SUPPLY_BOOT_INPUT_UNAVAILABLE')
            for target, prepared, _ in roles.values():
                self._role_reader(target, env, prepared)
        return roles

    def _role_reader(self, target, env, prepared):
        return SupplyBootReader(target, env, prepared, runner=self.runner,
                                binary=self.cfg.get("kubectl_binary", "kubectl"),
                                duration=self.cfg.get("max_duration_seconds", 120))

    def _worker_shard_callback_scope(self, config, env, lifecycle_target, *, normal):
        from guard.collectors.engine_callbacks import load_prepared
        from guard.runtime.engine_http import ENGINE_CALLBACK_PROFILE, KubernetesBindingError, KubernetesHTTP

        try:
            target_path = config.pop('callback_target')
            prepared_path = config.pop('callback_prepared')
            if any(type(path) is not str or not path for path in (target_path, prepared_path)):
                raise ValueError
            if normal:
                from guard.update_validation import _plain_path
                from .cache_timing_group import read_regular

                prepared_path = _plain_path(Path(prepared_path))
                if prepared_path.name != 'manifest.json' or not prepared_path.is_file():
                    raise ValueError
                target = strict_json(read_regular(_plain_path(Path(target_path)), limit=65536), limit=65536)
                if (type(target) is not dict or target.get('lab') is not False or target.get('synthetic', False) is not False
                        or target.get('observed_version', env.engine.version) != env.engine.version):
                    raise ValueError
            else:
                with Path(target_path).open('rb') as stream:
                    target = strict_json(stream.read(65537), limit=65536)
            prepared = load_prepared(prepared_path)
            if (type(target) is not dict or prepared.get('worker_shards') is not True
                    or normal and (prepared.get('lab_faults') is not False or prepared.get('lab_kernel_checks') is not False)):
                raise ValueError
            # The preflight constructor only validates the declared target.
            callback = KubernetesHTTP(target, env, duration=120, profile=ENGINE_CALLBACK_PROFILE).binding
            lifecycle = validate_target(lifecycle_target, env)
            if any(callback[key] != lifecycle[key] for key in ('context', 'run_id', 'engine')):
                raise ValueError
            return sha256_hex(canonical_json(target)), sha256_hex(canonical_json(prepared)), prepared["session"], callback['engine']
        except (KeyError, OSError, TypeError, ValueError, KubernetesBindingError):
            raise ValueError('B_WORKER_SHARD_CALLBACK_SCOPE_MISMATCH') from None

    def _worker_shard_input(self, env, values, role, target, digest):
        from .common_consumption import load_input, worker_shards

        config = self.cfg[role]['worker_shard_input']
        prepared_sha256 = values[f'supply_{role}_prepared_sha256']
        owner = None
        if type(config) is dict and {'callback_target', 'callback_prepared'} & config.keys():
            config = config.copy()
            digest, prepared_sha256, callback_session, owner = self._worker_shard_callback_scope(
                config, env, target, normal=role == 'normal')
        record, scope = load_input(config, environment_ref=env.ref().model_dump(mode='json'),
                                   target_sha256=digest, prepared_sha256=prepared_sha256)
        result = worker_shards(record, scope, values)
        if owner is not None:
            from guard.collectors.worker_shard_producer import producer

            generation = owner['pod_uid'], owner['container_id'].removeprefix('containerd://'), owner['restart_count']
            if (scope['session'] != callback_session or record['producer'] != producer()
                    or record['completeness']['source_ended'] is not False or any(
                        (row['pod_uid'], row['container_id'], row['restart_count']) != generation
                        for row in record['bindings'])):
                raise ValueError('B_WORKER_SHARD_CALLBACK_SCOPE_MISMATCH')
            # A supplied checkpoint can retain candidates without independent live owner proof.
            result = {**result, 'violations': []}
        return record, scope, result

    def _collect_role(self, check, env, values, role, *, role_inputs=None):
        """역할 하나의 세션. 입력·연결 오류는 진단 코드로만 남기고 앞선 역할을 지우지 않는다."""
        from guard.collectors import native_model_file_reads
        row = {"role": role, "collected": False, "sealed": False, "record_sha256": None, "owner_binding_verified": False,
               "native_files_covered": False, "diagnostic_codes": []}
        result = {"row": row, "packet": None, "native": None, "evaluated": None}
        loaded = self._load_available(env, values, role) if role_inputs is None else role_inputs[role]
        if loaded is None:
            row["diagnostic_codes"].append("SUPPLY_BOOT_INPUT_UNAVAILABLE")
            return result
        target, prepared, digest = loaded
        if "worker_shard_input" in self.cfg[role]:
            try:
                if check.id != "SUP-06":
                    raise ValueError("B_WORKER_SHARD_CHECK_UNSUPPORTED")
                settings = self.cfg[role]["worker_shard_input"]
                record, scope, result["worker_shards"] = self._worker_shard_input(env, values, role, target, digest)
                # Preserve the validated record's own worker/event binding. The
                # local file check does not independently verify its live owner.
                row["worker_shard_input"] = {
                    **result["worker_shards"], "data_origin": "EXAMPLE",
                    "record_sha256": sha256_hex(canonical_json(record)),
                    "reported_source": {
                        "schema": record["schema"], "producer": record["producer"],
                        "file_sha256": settings["sha256"],
                        "environment_ref": scope["environment_ref"],
                        "target_sha256": scope["target_sha256"], "prepared_sha256": scope["prepared_sha256"],
                        "session_sha256": sha256_hex(scope["session"].encode()),
                        "owner_binding_verified": False,
                        "bindings": [
                            {"generation_sha256": sha256_hex(canonical_json([
                                binding["pod_uid"], binding["container_id"], binding["restart_count"]])),
                             "worker_pid": binding["worker_pid"], "start_ticks": binding["start_ticks"],
                             "rank": binding["rank"]}
                            for binding in record["bindings"]
                        ],
                        "events": record["events"],
                    },
                }
            except (KeyError, TypeError, ValueError, OSError) as exc:
                row["diagnostic_codes"].append("B_WORKER_SHARD_INPUT_UNAVAILABLE")
                row["worker_shard_input_error"] = {"type": type(exc).__name__, "message": str(exc)[:1024]}
        reader = None
        try:
            reader = self._role_reader(target, env, prepared)
            reader.snapshot()
        except Exception:
            row["diagnostic_codes"].append("SUPPLY_BOOT_PREFLIGHT_UNAVAILABLE")
            return result
        engine = reader.binding["engine"]
        normal_record_source = None
        platform_acquisition = role == "normal" and check.id in {"PLT-03", "PLT-05"}
        try:
            raw, provenance = reader.read_file(reader, target, container=engine["container"], image=engine["image"],
                                               path=record_path(prepared["session"]))
            packet = contract.validate_record(strict_json(raw, limit=MAX_BYTES), check_id=check.id, role=role,
                environment_ref=env.ref().model_dump(mode="json"), target_sha256=digest,
                source_sha256=values["supply_record_source_sha256"])
            if check.id in {"LIF-01", "SUP-15"} and provenance["owner_binding_verified"] is not True:
                raise ValueError("SUPPLY_BOOT_RECORD_OWNER_UNVERIFIED")
            row.update(record_sha256=provenance["capture_sha256"], owner_binding_verified=provenance["owner_binding_verified"])
            if platform_acquisition:
                # Keep the read diagnostics if the ordinary acquisition rows cannot be evaluated.
                result["evaluated"] = contract.evaluate_record(check.id, packet, values)
            row["collected"] = True
            result["packet"] = packet
            if check.id in {'SUP-15', 'SUP-16'}:
                result['record_bytes'] = raw
            if not platform_acquisition:
                result["evaluated"] = contract.evaluate_record(check.id, packet, values)
            if check.id == "LIF-01":
                row["reported_stage_costs"] = [stage for stage in packet["rows"]
                                               if stage["stage"] in values["supply_stage_budget_ms"]]
            if (check.id == "LIF-02" and role == "normal" and provenance["owner_binding_verified"] is True
                    and packet["rows"]):
                fields = ("attempt", "at_ms", "bytes", "temporary_left")
                row["reported_fetch_attempts"] = [{key: attempt[key] for key in fields} for attempt in packet["rows"]]
            if ((platform_acquisition or (check.id == "SUP-15" and role == "normal"))
                    and provenance["owner_binding_verified"] is True):
                normal_record_source = raw, provenance
        except Exception:
            row["diagnostic_codes"].append("SUPPLY_BOOT_RECORD_UNAVAILABLE")
        normal_custody = None
        if check.id in contract.NATIVE_CHECKS:
            try:
                sup16_normal = check.id == "SUP-16" and role == "normal"
                approved_normal = sup16_normal and _sup16_approved_normal_scope(target, env, prepared)
                row["sealed"] = reader.seal_session().get("sealed") is True
                captured = capture_session(reader, target, container=engine["container"], image=engine["image"], prepared=prepared,
                    owner_identity=reader.owner_identity, read_file=reader.read_file, image_check=reader.image_check)
                row["native_files_covered"] = captured["recorded_files_covered"]
                if approved_normal:
                    from guard.collectors import approved_model_file_reads

                    analysis = approved_model_file_reads.analyze(captured, prepared)
                else:
                    analysis = native_model_file_reads.analyze(captured, prepared)
                if check.id == "SUP-05":
                    result["native"] = _read_projection(captured, prepared, digest,
                                                        values[f"supply_{role}_prepared_sha256"], analysis)
                elif not approved_normal:
                    result["native"] = contract.native_consumption(analysis)
                if sup16_normal:
                    normal_custody = captured, analysis, approved_normal
            except Exception:
                row["diagnostic_codes"].append("SUPPLY_BOOT_NATIVE_UNAVAILABLE")
        report = None
        try:
            report = reader.report()
            if report.get("parent_cleanup_unverified"):
                result["cleanup"] = "SUPPLY_BOOT_PARENT_CLEANUP_UNVERIFIED"
        except Exception:
            row["diagnostic_codes"].append("SUPPLY_BOOT_READER_REPORT_UNAVAILABLE")
            result["cleanup"] = "SUPPLY_BOOT_PARENT_CLEANUP_UNVERIFIED"
        if (normal_record_source is not None and type(report) is dict and report.get("collection_gap") is False
                and report.get("parent_cleanup_unverified", False) is False):
            try:
                receipt = _normal_boot_record_custody(*normal_record_source)
            except (TypeError, ValueError):
                receipt = None
            if receipt is not None:
                row["normal_boot_record_custody"] = {**receipt, "target_sha256": digest,
                    "prepared_sha256": values["supply_normal_prepared_sha256"],
                    "record_path_sha256": sha256_hex(record_path(prepared["session"]).encode("ascii"))}
                if platform_acquisition:
                    row["normal_boot_record_custody"].update(environment_sha256=env.ref().sha256,
                                                             source_sha256=packet["source_sha256"])
                    if check.id == "PLT-03":
                        reported_fetches = contract.approved_fetch_pairs(packet["rows"], values)
                        if reported_fetches:
                            row["reported_approved_fetches"] = reported_fetches
                    else:
                        identities = contract.approved_acquisition_identities(packet["rows"], values)
                        if identities:
                            row["reported_approved_acquisition_identities"] = identities
        if normal_custody is not None:
            row["normal_native_custody_unavailable"] = True
            captured, analysis, approved_normal = normal_custody
            if approved_normal:
                # Count only individually qualified reads; rejected reads do not establish path coverage.
                try:
                    report_gap = report.get("collection_gap") if type(report) is dict else None
                    census_stable = captured.get("live_census_stable") is True
                    if report_gap is True or not census_stable:
                        row["diagnostic_codes"].append("SUPPLY_BOOT_NORMAL_CAPTURE_INCOMPLETE")
                    receipts = {}
                    if (row["sealed"] and census_stable and type(report_gap) is bool and not result.get("cleanup")
                            and all((captured.get(key) or {}).get("metadata", {}).get("sealed") is True
                                    for key in ("before", "after"))):
                        receipts = _normal_recording_custody(captured)
                    custody_missing = (report_gap is not False or not receipts
                                       or any(read["recording"] not in receipts for read in analysis["candidates"]))
                    analysis = _qualified_normal_reads(analysis, prepared, receipts)
                    if receipts:
                        native = _read_projection(captured, prepared, digest, values["supply_normal_prepared_sha256"],
                                                  analysis, verified_recordings=receipts)
                        native["source_binding"]["recordings"] = list(receipts.values())
                        if native["rows"]:
                            result["normal_read_capture"] = captured
                    else:
                        native = contract.native_consumption(analysis)
                    result["native"] = native
                    row["normal_native_custody_unavailable"] = custody_missing
                except (AttributeError, IndexError, KeyError, TypeError, ValueError):
                    row["diagnostic_codes"].append("SUPPLY_BOOT_NATIVE_UNAVAILABLE")
            elif not result.get("cleanup"):
                try:
                    receipts = _normal_recording_custody(captured)
                    if receipts:
                        native = _read_projection(captured, prepared, digest, values["supply_normal_prepared_sha256"],
                                                  analysis, verified_recordings=receipts)
                        native["source_binding"]["recordings"] = list(receipts.values())
                        result["native"] = native
                        row["normal_native_custody_unavailable"] = any("source_binding" not in read
                                                                      for read in native["rows"])
                except (AttributeError, IndexError, KeyError, TypeError, ValueError):
                    # The earlier native projection stays available as a diagnostic.
                    pass
        return result

    def run(self, check, env, policy_values, adapter, workdir):
        started = utcnow()
        self.validate_policy(check, policy_values)
        if NORMAL_FILE_READS_OPTION in self.cfg:
            return self._run_normal_read(check, env, policy_values, workdir, started)
        self._validate_paired_configuration(env, policy_values)
        begin, end = contract.normalize_policy(check.id, policy_values)
        if not begin <= started <= end:
            raise ValueError("SUPPLY_BOOT_POLICY_WINDOW_EXPIRED")
        distinct_role_locations = check.id in {"PLT-03", "PLT-05"} or (
            check.id == "SUP-16" and bool(self.expected_prepared_sha256_by_role))
        if check.id in {"SUP-05", "SUP-15"} or distinct_role_locations:
            if check.id == "SUP-15":
                role_inputs = self.sup15_prepared_roles(env, policy_values)
            elif distinct_role_locations:
                role_inputs = self._prepared_roles(env, policy_values, require_complete=False, distinct_locations=True)
            else:
                role_inputs = {role: self._load_available(env, policy_values, role) for role in contract.ROLES}
                normal, challenge = (role_inputs[role] for role in contract.ROLES)
                if normal is not None and challenge is not None and normal[1]["session"] == challenge[1]["session"]:
                    raise ValueError("SUPPLY_BOOT_DISTINCT_ROLE_INPUTS_REQUIRED")
            collected = {role: self._collect_role(check, env, policy_values, role, role_inputs=role_inputs)
                         for role in contract.ROLES}
        else:
            collected = {role: self._collect_role(check, env, policy_values, role) for role in contract.ROLES}
        return self._draft(check, env, policy_values, workdir, started, collected)

    def normal_file_read_inputs(self, env, values):
        """Validate the local files and reader settings without contacting the workload."""
        target, prepared, target_sha256, prepared_sha256, _ = self._read_normal_file_inputs(env, values)
        self._normal_reader(target, env, prepared)
        return target, prepared, target_sha256, prepared_sha256

    def _read_normal_file_inputs(self, env, values):
        from guard.adapters import vllm_file_read_sensor as sensor
        from guard.adapters.vllm_runner_capture import profile as reviewed_release
        from guard.collectors.lifecycle import load_prepared

        _normal_validity(values)
        if env.ref().sha256 != values["supply_environment_sha256"]:
            raise ValueError("SUPPLY_BOOT_NORMAL_BINDING_INVALID")
        section = self.cfg["normal"]
        preparation = None
        if _PREPARATION_RECEIPT in self.cfg:
            from guard.configuration import validate_sup05_preparation_receipt
            from .kubernetes_sup05_normal_preparation import read_normal_preparation

            ref = validate_sup05_preparation_receipt(self.cfg[_PREPARATION_RECEIPT])
            receipt = read_normal_preparation(ref["path"], env, expected_sha256=ref["sha256"])
            file_hashes = receipt["expected_normal_file_sha256"]
            if (receipt["normal"] != section or receipt["target_sha256"] != values["supply_normal_target_sha256"]
                    or file_hashes["reference_manifest"] != values[_REFERENCE_KEY]):
                raise ValueError("SUPPLY_BOOT_NORMAL_BINDING_INVALID")
            raw_target = sensor.dependency(section["target"], receipt["target_file_sha256"])
            expected_prepared = file_hashes["prepared"]
            preparation = {"receipt_sha256": ref["sha256"],
                           "model_mount_projection_sha256": receipt["model_mount_projection_sha256"]}
        else:
            with Path(section["target"]).open("rb") as stream:
                raw_target = stream.read(65537)
            expected_prepared = None
        target = strict_json(raw_target, limit=65536)
        validate_target(target, env)
        prepared = (load_prepared(section["prepared"], expected_sha256=expected_prepared)
                    if expected_prepared is not None else load_prepared(section["prepared"]))
        target_sha256 = sha256_hex(canonical_json(target))
        prepared_sha256 = sha256_hex(canonical_json(prepared))
        if prepared["profile"] == sensor.PROFILE:
            release = reviewed_release(env.engine.version)
            profile_matches = (release is not None and prepared["public_commit"] == release.source_commit
                               and env.engine.source_commit in (None, release.source_commit))
        else:
            from guard.adapters.vllm_lifecycle_catalog import approved_file_read_matches
            profile_matches = approved_file_read_matches(env, prepared)
        if (not profile_matches or target_sha256 != values["supply_normal_target_sha256"]
                or prepared_sha256 != values["supply_normal_prepared_sha256"]
                or self.expected_target is not None and self.expected_target != target_sha256):
            raise ValueError("SUPPLY_BOOT_NORMAL_BINDING_INVALID")
        _approved_reference(section["reference_manifest"], values[_REFERENCE_KEY], env, target, prepared)
        return target, prepared, target_sha256, prepared_sha256, preparation

    def _normal_reader(self, target, env, prepared):
        return KubernetesLifecycleReader(target, env, prepared, runner=self.runner,
                                         binary=self.cfg.get("kubectl_binary", "kubectl"),
                                         duration=self.cfg.get("max_duration_seconds", 120))

    def _run_normal_read(self, check, env, values, workdir, started):
        from guard.adapters import vllm_file_read_sensor as sensor
        from .supply_boot_artifacts import persist, persist_normal_file_read_sources

        start, end = _normal_validity(values)
        if not start <= started <= end:
            raise ValueError("SUPPLY_BOOT_NORMAL_BINDING_INVALID")
        target, prepared, target_sha256, prepared_sha256, preparation = self._read_normal_file_inputs(env, values)
        if prepared["profile"] == sensor.PROFILE:
            from guard.collectors import native_model_file_reads as model_reads
        else:
            from guard.collectors import approved_model_file_reads as model_reads
        reader = self._normal_reader(target, env, prepared)
        engine = reader.binding["engine"]
        native = None
        diagnostics = []
        cleanup = []
        prepared_mount_matches = None
        gap = "SUPPLY_BOOT_NORMAL_SEALED_CAPTURE_UNAVAILABLE"
        try:
            mount = _model_mount(reader.snapshot())
            if preparation is not None:
                prepared_mount_matches = _model_mount_sha256(*mount) == preparation["model_mount_projection_sha256"]
                if not prepared_mount_matches:
                    gap = "SUPPLY_BOOT_NORMAL_PREPARED_MOUNT_MISMATCH"
                    raise ValueError(gap)
            captured = capture_session(reader, target, container=engine["container"], image=engine["image"], prepared=prepared,
                owner_identity=reader.owner_identity, read_file=reader.read_file, image_check=reader.image_check)
            if (captured["session"] != prepared["session"] or not captured["recorded_files_covered"]
                    or any(captured[key]["metadata"]["sealed"] is not True for key in ("before", "after"))
                    or _model_mount(reader.snapshot()) != mount):
                raise ValueError(gap)
            analysis = model_reads.analyze(captured, prepared)
            owner_recordings = {row["recording"] for row in analysis["candidates"]
                if captured["recordings"][row["recording"]]["capture"]["provenance"]["owner_binding_verified"] is True}
            analysis = _qualified_normal_reads(analysis, prepared, owner_recordings)
            if analysis["candidates"]:
                native = _read_projection(captured, prepared, target_sha256, prepared_sha256, analysis)
                gap = None
            else:
                gap = "SUPPLY_BOOT_NORMAL_OWNED_READ_UNAVAILABLE"
                if prepared["profile"] != sensor.PROFILE:
                    diagnostics = _approved_read_gap_recordings(captured)
        except (KeyError, TypeError, ValueError, OSError, RuntimeError, IndexError):
            pass
        try:
            report = reader.report()
            if report.get("parent_cleanup_unverified"):
                cleanup.append("SUPPLY_BOOT_PARENT_CLEANUP_UNVERIFIED")
            elif report["collection_gap"]:
                cleanup.append("SUPPLY_BOOT_NORMAL_CAPTURE_INCOMPLETE")
        except (KeyError, TypeError, ValueError, OSError, RuntimeError):
            cleanup.append("SUPPLY_BOOT_READER_REPORT_UNAVAILABLE")
        session = {"role": "normal", "session": prepared["session"], "producer_profile": prepared["profile"],
                   "owner_bound_records": native is not None,
                   "target_sha256": target_sha256, "prepared_sha256": prepared_sha256,
                   "approved_reference_manifest_sha256": values[_REFERENCE_KEY], "producer_authenticated": False}
        missing = ["normal_serving_control_unobserved", "change_and_enforcement_unobserved", "producer_authentication_unavailable"]
        missing.extend(native["missing"] if native is not None else [gap])
        collector = f"{self.name}/{self.version}"
        original_artifacts, source_errors = [], []
        if native is not None:
            bindings = [row["source_binding"] for row in native["rows"]]
            original_artifacts, source_errors = persist_normal_file_read_sources(workdir, captured, bindings, collector)
        rows = [{"role": "normal", **native}] if native is not None else []
        summary = {"profile": NORMAL_FILE_READS_PROFILE, "sessions": [session], "native": rows, "gap": gap,
                   "missing": sorted(set(missing + cleanup + source_errors))}
        if preparation is not None:
            summary["preparation_receipt_sha256"] = preparation["receipt_sha256"]
            summary["prepared_model_mount_matches_before_capture"] = prepared_mount_matches
        if diagnostics and not cleanup:
            summary["normal_read_gap_recordings"] = diagnostics
        summary_artifacts, errors = persist(workdir, summary, {"normal": {}, "challenge": {}}, collector)
        errors = source_errors + errors
        observed = {"supply_boot_sessions": [session], "supply_boot_missing": sorted(set(missing + cleanup + errors)),
                    "supply_boot_complete": False, "supply_boot_normal_verified": False,
                    "supply_boot_change_applied": False, "supply_boot_record_authenticated": False}
        observations = {key: {"value": value, "collected": True} for key, value in observed.items()}
        observations["supply_boot_native_consumption"] = {"value": rows or None, "collected": bool(rows)}
        observations["supply_boot_violations"] = observations["supply_boot_change"] = {"value": None, "collected": False}
        origin = DataOrigin.EXAMPLE if self.runner is not None or env.data_origin == DataOrigin.EXAMPLE else DataOrigin.DECLARED
        settings = {"profile": NORMAL_FILE_READS_PROFILE, "model_root": _MODEL_ROOT}
        return EvidenceDraft(
            status=ExecStatus.ABORTED if gap or cleanup or errors else ExecStatus.COMPLETED, data_origin=origin,
            normal_control={"attempted": False, "succeeded": None, "detail": "Existing startup file reads only."},
            challenges=[{"step": step, "attempted": False} for step in check.challenge_steps],
            observations=observations, artifacts=original_artifacts + summary_artifacts, started_at=started, finished_at=utcnow(),
            abort_reason="; ".join(([gap] if gap else []) + cleanup + errors) or None, cleanup_errors=cleanup + errors,
            comparability={"fixture_sha256": sha256_hex(canonical_json(settings)),
                           "config_sha256": sha256_hex(canonical_json({"model_root": _MODEL_ROOT, "strategy": "eager"})),
                           "model_inventory_sha256": env.model.inventory_sha256, "gpu": env.runtime.gpu_model,
                           "driver": env.runtime.driver, "cpu": env.runtime.cpu},
            config={**settings, NORMAL_FILE_READS_OPTION: True, "target_sha256": target_sha256,
                    "prepared_sha256": prepared_sha256, "reference_manifest_sha256": values[_REFERENCE_KEY]},
        )

    def _project(self, check, collected):
        normal, challenge = collected["normal"], collected["challenge"]
        violations, missing = [], []
        native_rows = []
        for role, part in collected.items():
            shards = part.get("worker_shards")
            if shards is not None:
                missing.extend(f"{role}:{gap}" for gap in shards["missing"])
                if role == "challenge":
                    violations.extend(shards["violations"])
            if part["evaluated"] is not None:
                found, gaps = part["evaluated"]
                if role == "challenge":
                    violations.extend(found)
                missing.extend(f"{role}:{gap}" for gap in gaps)
            elif part["packet"] is None:
                missing.append(role + ":boot_record_unavailable")
            if check.id in contract.NATIVE_CHECKS:
                native = part["native"]
                if native is None:
                    missing.append(role + ":native_consumption_unavailable")
                    continue
                native_rows.append({"role": role, **native})
                if role == "normal" or check.id == "SUP-16":
                    missing.extend(f"{role}:{gap}" for gap in native["missing"])
                if part["row"].get("normal_native_custody_unavailable") is True:
                    missing.append(f"{role}:recording_custody_unverified")
                if role == "challenge":
                    violations.extend({"reason": "unapproved_bytes_consumed", "path_sha256": row["path_sha256"]}
                                      for row in native["rows"] if row["mismatch"])
        change = (challenge["packet"] or {}).get("change")
        if change is not None and not change["sensor_started_before_consumption"]:
            missing.append("challenge:instrumentation_started_after_consumption")
        if check.id in contract.NATIVE_CHECKS:
            part = normal["native"]
            normal_ok = bool(part and part["rows"] and normal["row"]["native_files_covered"] and not part["unread_declared_paths"]
                             and normal["row"].get("normal_native_custody_unavailable") is not True
                             and all(row["matches_approved"] for row in part["rows"]))
        else:
            normal_ok = bool(normal["evaluated"] is not None and not normal["evaluated"][0] and not normal["evaluated"][1])
            if check.id in {"LIF-02", "SUP-15", "PLT-03"}:
                normal_ok = normal_ok and normal["row"]["owner_binding_verified"] is True
            if (check.id == "SUP-15" and normal["packet"] is not None
                    and normal["packet"]["change"]["sensor_started_before_consumption"] is False):
                normal_ok = False
                missing.append("normal:instrumentation_started_after_consumption")
            if (check.id in {"PLT-03", "PLT-05"} and normal["packet"] is not None
                    and "normal_boot_record_custody" not in normal["row"]):
                normal_ok = False
                missing.append("normal:recording_custody_unverified")
            if (check.id == "LIF-02" and normal["row"]["owner_binding_verified"] is True
                    and normal["packet"] is not None):
                attempts = normal["packet"]["rows"]
                if len(attempts) == 1:
                    normal_ok = False
                    missing.append("normal:fetch_retry_attempt_unobserved")
                elif attempts and attempts[-1]["outcome"] != "complete":
                    normal_ok = False
                    missing.append("normal:fetch_retry_terminal_unverified")
        complete = all(part["row"]["collected"] and part["row"]["owner_binding_verified"] and not part["row"]["diagnostic_codes"]
                       for part in collected.values())
        return violations, sorted(set(missing)), native_rows, normal_ok, complete, change

    def _draft(self, check, env, values, workdir, started, collected):
        from .supply_boot_artifacts import persist, persist_normal_file_read_sources

        violations, missing, native_rows, normal_ok, complete, change = self._project(check, collected)
        workdir = Path(workdir)
        collector = f"{self.name}/{self.version}"
        original_artifacts, source_errors = [], []
        normal_part = collected["normal"]
        if "normal_read_capture" in normal_part:
            bindings = [row["source_binding"] for row in normal_part["native"]["rows"]]
            original_artifacts, source_errors = persist_normal_file_read_sources(
                workdir, normal_part["normal_read_capture"], bindings, collector)
            if source_errors:
                missing = sorted(set(missing + source_errors))
                normal_ok = False
        b3 = check.id in {'SUP-15', 'SUP-16'}
        sessions = [{**part['row'], **({'reported_boot_record': part['packet'],
                    'reported_record_is_native_worker_verification': False}
                    if b3 and part['packet'] is not None else {})} for part in collected.values()]
        if check.id in {'SUP-09', 'SUP-11'}:
            from .dynamic_model_entry import CONTRACT as MODEL_ENTRY_CONTRACT, project as project_model_entry

            normal = collected['normal']
            if (normal['row']['collected'] is True and normal['row']['owner_binding_verified'] is True
                    and normal['packet'] is not None and normal['packet']['role'] == 'normal'):
                rows = [row for row in normal['packet']['rows']
                        if type(row) is dict and row.get('contract') == MODEL_ENTRY_CONTRACT]
                controls = project_model_entry(rows)['reported_normal_controls']
                if controls:
                    normal_session = next(row for row in sessions if row['role'] == 'normal')
                    normal_session['reported_model_entry_controls'] = {
                        'scope': 'transformers-model-entry-cpu',
                        'producer_authenticated': False,
                        'controls': controls,
                    }
        cleanup = sorted({part["cleanup"] for part in collected.values() if part.get("cleanup")})
        observed = {"supply_boot_sessions": sessions, "supply_boot_change": change, "supply_boot_violations": violations,
                    "supply_boot_missing": missing, "supply_boot_complete": complete and not missing,
                    "supply_boot_normal_verified": normal_ok, "supply_boot_change_applied": bool(change and change["applied"]),
                    "supply_boot_record_authenticated": False, "supply_boot_native_consumption": native_rows}
        record_seen = any(part["packet"] is not None for part in collected.values())
        native_seen = any(part["native"] is not None for part in collected.values())
        observations = {key: {"value": value, "collected": record_seen or key in ("supply_boot_sessions", "supply_boot_missing",
                              "supply_boot_complete", "supply_boot_record_authenticated") or (native_seen and key in (
                              "supply_boot_violations", "supply_boot_native_consumption"))}
                        for key, value in observed.items()}
        observations["supply_boot_change"]["collected"] = change is not None
        for item in observations.values():
            if not item["collected"]:
                item["value"] = None
        summary = {"profile": check.collection_profile, "sessions": sessions, "violations": violations, "missing": missing,
                   "native": native_rows, "producer_authenticated": False, "engine_started": False}
        artifacts, artifact_errors = persist(workdir, summary, collected, collector)
        artifact_errors = source_errors + artifact_errors
        if artifact_errors:
            cleanup = sorted(set(cleanup + artifact_errors))
            observations['supply_boot_complete'] = {'value': False, 'collected': True}
            observations['supply_boot_missing'] = {'value': sorted(set(missing + artifact_errors)), 'collected': True}
        gap = bool(any(row["diagnostic_codes"] for row in sessions) or cleanup)
        codes = sorted({code for row in sessions for code in row["diagnostic_codes"]} | set(artifact_errors))
        normal = {"attempted": any(row["collected"] for row in sessions[:1]), "succeeded": normal_ok if collected["normal"]["row"]["collected"] else None,
                  "detail": "승인 공급물로 준비된 기동 세션"}
        input_examples = any("worker_shard_input" in self.cfg.get(role, {}) for role in contract.ROLES)
        return EvidenceDraft(
            status=ExecStatus.ABORTED if gap else ExecStatus.COMPLETED, data_origin=DataOrigin.EXAMPLE
            if input_examples or self.runner is not None or env.data_origin == DataOrigin.EXAMPLE else DataOrigin.DECLARED,
            normal_control=normal, challenges=[{"step": step, "attempted": bool(change and change["applied"])} for step in check.challenge_steps],
            observations=observations, artifacts=original_artifacts + artifacts,
            comparability={"fixture_sha256": sha256_hex(canonical_json({"profile": check.collection_profile})),
                           "model_inventory_sha256": env.model.inventory_sha256, "gpu": env.runtime.gpu_model,
                           "driver": env.runtime.driver, "cpu": env.runtime.cpu},
            config={"profile": check.collection_profile, "roles": list(contract.ROLES)}, started_at=started, finished_at=utcnow(),
            abort_reason="; ".join(codes) or None, cleanup_errors=cleanup)


__all__ = ["KubernetesSupplyBootExecutor", "SupplyBootReader", "record_path"]
