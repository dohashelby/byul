"""REQ-06 installed observer evidence for an owned strict environment."""

from pathlib import Path
import os
import re

from guard.adapters.engine_provider import get_provider
from guard.collectors.file import load_bounded_json
from guard.collectors.owned_profiler import verify_sources
from guard.configuration import STORED_SOURCE_METADATA_OPTION
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP, REQUEST_BINDING_PROFILE
from guard.runtime.kubernetes_stored_response_scope import OPERATIONS, ORIGINS
from .base import DraftArtifact, EvidenceDraft, record_origin_ceiling
from .lifecycle_common_input_consumption import _read
from .observation_contract import fingerprint
from .stored_response_contract import POLICY_TYPES, PROFILE, reviewed_sources, stamp


def retain_source_originals(refs,workdir):
    """Retain provider-validated bounded originals in the attempt's EVD dir.

    File retention is not source admission or authentication. Preserve the
    shared dependency reader's original hash/stability/byte bounds unchanged.
    """
    from guard.adapters.vllm_file_read_sensor import dependency,MAX_SCOPE_BYTES
    if type(refs) is not list or len(refs)>24:raise ValueError('STORED_SOURCE_ARTIFACT_REFS_INVALID')
    if not refs:return []
    names=set();total=0;originals=[]
    for ref in refs:
        if (type(ref) is not dict or set(ref)!={'name','path','sha256','bytes'}
                or type(ref['name']) is not str or re.fullmatch('[A-Za-z0-9_.-]{1,128}',ref['name']) is None
                or ref['name'] in names or type(ref['path']) is not str or not ref['path']
                or type(ref['sha256']) is not str or re.fullmatch('[0-9a-f]{64}',ref['sha256']) is None
                or type(ref['bytes']) is not int or not 0<ref['bytes']<=MAX_SCOPE_BYTES):
            raise ValueError('STORED_SOURCE_ARTIFACT_REFS_INVALID')
        names.add(ref['name']);total+=ref['bytes']
        if total>8*1024**2:raise ValueError('STORED_SOURCE_ARTIFACT_BYTES_INVALID')
        raw=dependency(ref['path'],ref['sha256'])
        if len(raw)!=ref['bytes']:raise ValueError('STORED_SOURCE_ARTIFACT_BYTES_INVALID')
        originals.append((ref['name'],raw))
    directory=Path(workdir)/'source-originals'
    if any(p.is_symlink() for p in (directory,*directory.parents)):
        raise ValueError('STORED_SOURCE_ARTIFACT_DIRECTORY_INVALID')
    Path(workdir).mkdir(parents=True,exist_ok=True);directory.mkdir(mode=0o700)
    result=[]
    for name,raw in originals:
        p=directory/name
        fd=os.open(p,os.O_CREAT|os.O_EXCL|os.O_WRONLY|getattr(os,'O_NOFOLLOW',0),0o600)
        with os.fdopen(fd,'wb') as stream:stream.write(raw);stream.flush();os.fsync(stream.fileno())
        result.append(DraftArtifact(name=name,path=p,collector='stored-source-originals/1'))
    return result

_DECLARED_POLICY = {"stored_origins", "stored_operations", "stored_retention"}
_SCOPE = "STORED_RESPONSE_SOURCE_SCOPE_INVALID"
_NORMAL = 'owned_normal_originals'
_NORMAL_PIN = 'owned_normal_originals_sha256'
_SAVED_ONLY = 'owned_normal_originals_snapshot_only'
_INCOMPLETE = 'owned_normal_capture_incomplete'


class KubernetesStoredResponseSourceExecutor:
    name = "stored_responses"
    version = "0.2.0+k8s-readonly-source-metadata"

    def __init__(self, cfg, *, runner=None, expected_target_sha256=None):
        self.cfg, self.runner, self.target_sha = cfg, runner, expected_target_sha256

    def validate_policy(self, check, values):
        if (check.id != "REQ-06" or check.executor != self.name or check.collection_profile != PROFILE
                or type(self.cfg) is not dict or self.cfg.get(STORED_SOURCE_METADATA_OPTION) is not True
                or set(self.cfg) - {STORED_SOURCE_METADATA_OPTION, "target", "prepared", "kubectl_binary",
                                    "max_duration_seconds", _NORMAL, _NORMAL_PIN, _SAVED_ONLY, _INCOMPLETE}
                or any(type(self.cfg.get(key)) is not str or not self.cfg[key] for key in ("target", "prepared"))
                or type(values) is not dict or (values.keys() != _DECLARED_POLICY and values.keys() != POLICY_TYPES.keys())
                or values["stored_retention"] != "retain-owned-lab-objects"):
            raise ValueError(_SCOPE)
        if ((_NORMAL in self.cfg) != (_NORMAL_PIN in self.cfg)
                or _NORMAL in self.cfg and (type(self.cfg[_NORMAL]) is not str or not self.cfg[_NORMAL]
                    or not fingerprint(self.cfg[_NORMAL_PIN]))):
            raise ValueError('STORED_NORMAL_ORIGINAL_CONFIGURATION_INVALID')
        if (_SAVED_ONLY in self.cfg and (self.cfg[_SAVED_ONLY] is not True
                or _NORMAL not in self.cfg or values.keys()!=POLICY_TYPES.keys())):
            raise ValueError('STORED_NORMAL_SNAPSHOT_CONFIGURATION_INVALID')
        if _INCOMPLETE in self.cfg and (self.cfg[_INCOMPLETE] is not True or self.cfg.get(_SAVED_ONLY) is not True):
            raise ValueError('STORED_NORMAL_INCOMPLETE_CONFIGURATION_INVALID')
        for key, allowed in (("stored_origins", ORIGINS), ("stored_operations", OPERATIONS)):
            items = values[key]
            if (type(items) is not list or not items or any(type(item) is not str or item not in allowed for item in items)
                    or len(set(items)) != len(items)):
                raise ValueError(_SCOPE)

    def prepared_sources(self, check, env, values, binding):
        self.validate_policy(check, values)
        if type(binding) is not dict or binding.keys() != {"record_session"}:
            raise ValueError("STORED_RESPONSE_SOURCE_SESSION_UNVERIFIED")
        prepared, prepared_sha = _read(self.cfg["prepared"])
        strategy = get_provider(env.engine.name).evidence_contract("stored_response_source_metadata", env, prepared)
        if strategy is None or strategy[0] != binding["record_session"]:
            raise ValueError("STORED_RESPONSE_SOURCE_SESSION_UNVERIFIED")
        reviewed_sources(env)
        return prepared_sha, strategy[1]

    def run(self, check, env, values, adapter, workdir):
        started = utcnow()
        try:
            prepared_sha, strategy = self.prepared_sources(check, env, values, {"record_session": values["stored_session"]})
            target = load_bounded_json(self.cfg["target"])
            if (type(target) is not dict or target.get("lab") is not False or not fingerprint(self.target_sha)
                    or sha256_hex(canonical_json(target)) != self.target_sha or self.target_sha != values["stored_target_sha256"]
                    or values["stored_environment_sha256"] != env.ref().sha256
                    or any(values["stored_" + name + "_source_sha256"] != digest for name, digest in reviewed_sources(env).items())
                    or not stamp(values["stored_validity_start"]) <= started <= stamp(values["stored_validity_end"])):
                raise ValueError
            transport = KubernetesHTTP(target, env, duration=self.cfg.get("max_duration_seconds", 30),
                binary=self.cfg.get("kubectl_binary", "kubectl"), runner=self.runner, profile=REQUEST_BINDING_PROFILE)
        except (KeyError, KubernetesBindingError, OSError, TypeError, ValueError):
            raise ValueError("STORED_RESPONSE_SOURCE_TARGET_UNVERIFIED") from None

        observed = None
        saved_only = self.cfg.get(_SAVED_ONLY) is True
        diagnostic = 'STORED_RESPONSE_SAVED_ASSESSMENT_ONLY' if saved_only else None
        if not saved_only:
            try:
                observed = verify_sources(transport, strategy, target=target, target_sha256=self.target_sha)
                if observed["binding_sha256"] != sha256_hex(canonical_json(transport.binding)):
                    raise ValueError
            except (KeyError, KubernetesBindingError, OSError, TypeError, ValueError):
                observed = None
                diagnostic = "STORED_RESPONSE_INSTALLED_SOURCE_UNVERIFIED"
        transport_report = transport.report()
        cleanup = list(transport_report["cleanup_errors"])
        if transport_report["collection_gap"] or cleanup:
            observed = None
            diagnostic = "STORED_RESPONSE_INSTALLED_SOURCE_UNVERIFIED"
        normal = None
        source_artifacts = []
        normal_error = False
        if _NORMAL in self.cfg:
            try:
                reader = get_provider(env.engine.name).evidence_contract('stored_response_saved_normal', env)
                if not callable(reader):
                    raise ValueError('STORED_NORMAL_READER_UNAVAILABLE')
                normal = reader(self.cfg[_NORMAL], self.cfg[_NORMAL_PIN], env=env,
                    values=values, target_sha256=self.target_sha)
                if saved_only and (normal.get('original_HTTP_bytes_reverified') is not True
                        or normal.get('saved_installed_source_assessment',{}).get(
                            'same_declaration_and_generation_references') is not True):
                    raise ValueError('STORED_NORMAL_SNAPSHOT_ASSESSMENT_REQUIRED')
                if (normal.get('capture_incomplete') is True)!=(self.cfg.get(_INCOMPLETE) is True):
                    raise ValueError('STORED_NORMAL_INCOMPLETE_CONFIGURATION_MISMATCH')
                if normal.get('capture_incomplete') is True:
                    diagnostic='STORED_NORMAL_CAPTURE_INCOMPLETE'
                source_artifacts=retain_source_originals(normal.get('source_original_artifacts',[]),workdir)
            except (KeyError, OSError, ValueError, TypeError):
                normal_error = True
                diagnostic = 'STORED_NORMAL_ORIGINALS_UNVERIFIED'
        artifacts = source_artifacts
        path = Path(workdir) / "stored_response_sources.json"
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(canonical_json({"prepared_sha256": prepared_sha, "target_sha256": self.target_sha,
                    "installed": observed, "diagnostic": diagnostic, "requested_origins": values["stored_origins"],
                    "requested_operations": values["stored_operations"], "object_owner_verified": False,
                    "worker_effect_verified": False,
                    **({'source_observation_mode':'saved_assessment_only'} if saved_only else {}),
                    **({'owned_normal': normal} if _NORMAL in self.cfg else {})}))
            artifacts.append(DraftArtifact(name=path.name, path=path, collector=f"{self.name}/{self.version}"))
        except OSError:
            cleanup.append("STORED_RESPONSE_SOURCE_ARTIFACT_UNAVAILABLE")
        observations={key: {"value": False, "collected": True} for key in ("stored_producer_authenticated",
            "stored_object_owner_verified", "stored_worker_effect_verified", "stored_scope_complete")}
        if normal is not None:
            observations.update({key:{'value':value,'collected':True}
                for key,value in normal['observations'].items()})
            if saved_only:
                observations['stored_missing']['value'] = sorted(set(observations['stored_missing']['value'])|
                    {'current_live_source_not_collected_saved_original_replay'})
        incomplete=normal is not None and normal.get('capture_incomplete') is True
        return EvidenceDraft(status=ExecStatus.ABORTED if cleanup or normal_error or incomplete else ExecStatus.COMPLETED,
            data_origin=record_origin_ceiling(env.data_origin, local_example=(
                transport.process_observation_origin == DataOrigin.EXAMPLE.value)),
            normal_control={"attempted": False, "succeeded": None},
            challenges=[{"step": step, "attempted": False} for step in check.challenge_steps],
            observations=observations,
            artifacts=artifacts, cleanup_errors=cleanup, abort_reason="STORED_RESPONSE_SOURCE_CAPTURE_INCOMPLETE" if cleanup else
                'STORED_NORMAL_ORIGINALS_UNVERIFIED' if normal_error else
                'STORED_NORMAL_CAPTURE_INCOMPLETE' if incomplete else None,
            config={"target_sha256": self.target_sha, "prepared_sha256": prepared_sha,
                **({_SAVED_ONLY:True} if saved_only else {}),
                **({_INCOMPLETE:True} if incomplete else {}),
                **({_NORMAL_PIN:self.cfg[_NORMAL_PIN]} if _NORMAL in self.cfg else {})},
            started_at=started, finished_at=utcnow())
