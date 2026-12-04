"""PLT-09 passive record delivery evidence from the owned collector journal."""

from pathlib import Path
from dataclasses import dataclass
import re

from guard.collectors.file import load_bounded_json
from guard.configuration import RECORD_DELIVERY_SESSION_OPTION
from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_http import KubernetesBindingError, KubernetesHTTP, LOG_INTEGRITY_PROFILE
from . import log_collection_gap, record_transport
from .base import DraftArtifact, EvidenceDraft, record_origin_ceiling
from .kubernetes_log_integrity import read_collection_file

SCHEMA = "guard-kubernetes-record-delivery/1"
SOURCE = "runtime-management-listener-to-observation-journal"
RUNTIME_PATH_SCHEMA = 'guard-runtime-record-path-capture/1'
RUNTIME_PATH_OPTION = 'runtime_path_evidence'
RUNTIME_PATH_PIN = 'runtime_path_evidence_sha256'
_HEX64 = re.compile(r"[0-9a-f]{64}")
_RECORD = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_ROW_HASHES = ("event_key", "source_line_sha256", "arrival_line_sha256")
_HOP_ORIGINALS = 'runtime_hop_originals'
_HOP_ORIGINALS_PIN = 'runtime_hop_originals_sha256'


@dataclass(frozen=True)
class EventDependencyRead:
    """Internal collector result; never construct this from RunConfig/JSON.

    The supplied collector owns actual file reads and authentication. This
    executor retains its originals in the same EVD, without qualifying TLS or
    treating an unrelated previous normal arrival as the selected event.
    """
    environment_ref: dict
    target_sha256: str
    session: str
    scope_sha256: str
    record: str
    event_key: str
    source_read_state: str
    artifacts: tuple
    data_origin: DataOrigin = DataOrigin.EXAMPLE


def _event_artifacts(read, *, environment_ref, target_sha256, session, workdir):
    if (type(read) is not EventDependencyRead or read.environment_ref != environment_ref
            or read.target_sha256 != target_sha256 or read.session != session
            or not all(type(v) is str and _HEX64.fullmatch(v) for v in (read.scope_sha256, read.event_key))
            or type(read.record) is not str or not _RECORD.fullmatch(read.record)
            or type(read.source_read_state) is not str or not _RECORD.fullmatch(read.source_read_state)
            or type(read.artifacts) is not tuple or len(read.artifacts) > 12
            or type(read.data_origin) is not DataOrigin
            or read.data_origin not in (DataOrigin.EXAMPLE, DataOrigin.DECLARED)):
        raise ValueError('KUBERNETES_EVENT_READ_COLLECTOR_SCOPE_INVALID')
    root = Path(workdir).resolve(); names = set()
    for artifact in read.artifacts:
        if (type(artifact) is not DraftArtifact or artifact.name in names
                or Path(artifact.name).name != artifact.name or artifact.path.is_symlink() or not artifact.path.is_file()
                or not artifact.path.resolve().is_relative_to(root)):
            raise ValueError('KUBERNETES_EVENT_READ_ARTIFACT_INVALID')
        names.add(artifact.name)
    return list(read.artifacts)


def matching_arrivals(receipt, status, *, environment_ref, target_sha256, session, status_sha256):
    """Bind source/journal digests to the corresponding normal arrival rows."""
    required = {"schema", "source", "environment_ref", "target_sha256", "session",
                "status_sha256", "source_snapshot_sha256", "journal_snapshot_sha256", "arrivals"}
    if (type(receipt) is not dict or receipt.keys() != required or receipt["schema"] != SCHEMA
            or receipt["source"] != SOURCE or receipt["environment_ref"] != environment_ref
            or receipt["target_sha256"] != target_sha256 or receipt["session"] != session
            or receipt["status_sha256"] != status_sha256
            or any(type(receipt[key]) is not str or not _HEX64.fullmatch(receipt[key])
                   for key in ("source_snapshot_sha256", "journal_snapshot_sha256"))
            or type(receipt["arrivals"]) is not list or len(receipt["arrivals"]) > 64):
        raise ValueError("KUBERNETES_RECORD_DELIVERY_RECEIPT_INVALID")
    rows = log_collection_gap.validate_record(status, environment_ref=environment_ref, session=session)["events"]
    selected = sorted((row["record"], row["arrived_at_ms"]) for row in rows
                      if row.get("absence_confirmed_through_ms") is None
                      and row["arrived_at_ms"] is not None and row["dependent_result"] is None
                      and row["gap_marked_at_ms"] is None and row["alert_at_ms"] is None
                      and 0 <= row["event_at_ms"] <= row["arrived_at_ms"] and row["clock_uncertainty_ms"] >= 0)
    actual = []
    event_keys = set()
    for row in receipt["arrivals"]:
        if (type(row) is not dict or row.keys() != {"record", "arrived_by_epoch_ms", *_ROW_HASHES}
                or type(row["record"]) is not str or not _RECORD.fullmatch(row["record"])
                or type(row["arrived_by_epoch_ms"]) is not int
                or any(type(row[key]) is not str or not _HEX64.fullmatch(row[key]) for key in _ROW_HASHES)
                or row["event_key"] in event_keys):
            raise ValueError("KUBERNETES_RECORD_DELIVERY_RECEIPT_INVALID")
        actual.append((row["record"], row["arrived_by_epoch_ms"]))
        event_keys.add(row["event_key"])
    if sorted(actual) != selected or len(set(actual)) != len(actual):
        raise ValueError("KUBERNETES_RECORD_DELIVERY_RECEIPT_INVALID")
    return receipt["arrivals"]


class KubernetesRecordDeliveryExecutor:
    name = "api_transport"
    version = "0.2.0+k8s-record-delivery"

    def __init__(self, cfg, *, runner=None, environ=None, expected_target_sha256=None,
                 event_dependency_collector=None):
        self.cfg = cfg
        self.runner = runner
        self.expected_target = expected_target_sha256
        # Code-only dependency, bound by the main same-attempt collector.
        # No configuration flag, descriptor or default issuer enables it.
        if event_dependency_collector is not None and not callable(event_dependency_collector):
            raise ValueError('KUBERNETES_EVENT_READ_COLLECTOR_INVALID')
        self.event_dependency_collector = event_dependency_collector

    def validate_policy(self, check, values):
        if (check.id != "PLT-09" or check.executor != self.name
                or check.collection_profile != record_transport.PROFILE
                or type(self.cfg) is not dict
                or set(self.cfg) - {"target", RECORD_DELIVERY_SESSION_OPTION, "kubectl_binary", "max_duration_seconds",
                                   RUNTIME_PATH_OPTION, RUNTIME_PATH_PIN, _HOP_ORIGINALS, _HOP_ORIGINALS_PIN}
                or type(self.cfg.get("target")) is not str or not self.cfg["target"]
                or type(self.cfg.get(RECORD_DELIVERY_SESSION_OPTION)) is not str
                or re.fullmatch(r"[0-9a-f]{32}", self.cfg[RECORD_DELIVERY_SESSION_OPTION]) is None):
            raise ValueError("KUBERNETES_RECORD_DELIVERY_SCOPE_INVALID")
        record_transport.validate_policy(values)
        if (RUNTIME_PATH_OPTION in self.cfg) != (RUNTIME_PATH_PIN in self.cfg):
            raise ValueError('KUBERNETES_RUNTIME_PATH_CONFIGURATION_INVALID')
        if ((_HOP_ORIGINALS in self.cfg)!=(_HOP_ORIGINALS_PIN in self.cfg)
                or _HOP_ORIGINALS in self.cfg and (RUNTIME_PATH_OPTION not in self.cfg
                    or type(self.cfg[_HOP_ORIGINALS]) is not str or not self.cfg[_HOP_ORIGINALS]
                    or type(self.cfg[_HOP_ORIGINALS_PIN]) is not str
                    or not _HEX64.fullmatch(self.cfg[_HOP_ORIGINALS_PIN]))):
            raise ValueError('KUBERNETES_RUNTIME_HOP_ORIGINALS_CONFIGURATION_INVALID')
        if RUNTIME_PATH_OPTION in self.cfg and (type(self.cfg[RUNTIME_PATH_OPTION]) is not str
                or not self.cfg[RUNTIME_PATH_OPTION] or type(self.cfg[RUNTIME_PATH_PIN]) is not str
                or not _HEX64.fullmatch(self.cfg[RUNTIME_PATH_PIN])):
            raise ValueError('KUBERNETES_RUNTIME_PATH_CONFIGURATION_INVALID')

    def run(self, check, env, values, adapter, workdir):
        self.validate_policy(check, values)
        started = utcnow()
        session = self.cfg[RECORD_DELIVERY_SESSION_OPTION]
        cleanup = []
        try:
            target = load_bounded_json(self.cfg["target"])
            if (type(target) is not dict or target.get("lab") is not False or self.expected_target is None
                    or sha256_hex(canonical_json(target)) != self.expected_target):
                raise ValueError
            transport = KubernetesHTTP(target, env, duration=self.cfg.get("max_duration_seconds", 30),
                binary=self.cfg.get("kubectl_binary", "kubectl"), runner=self.runner, profile=LOG_INTEGRITY_PROFILE)
        except (KubernetesBindingError, OSError, TypeError, ValueError):
            raise ValueError("KUBERNETES_RECORD_DELIVERY_TARGET_UNVERIFIED") from None

        evidence = None
        diagnostics = []
        try:
            receipt, receipt_capture = read_collection_file(
                transport, target, session, "record-delivery.json", cleanup)
            status, status_capture = read_collection_file(
                transport, target, session, "collection-status.json", cleanup)
            arrivals = matching_arrivals(receipt, status, environment_ref=env.ref().model_dump(mode="json"),
                target_sha256=self.expected_target, session=session, status_sha256=status_capture["file_sha256"])
            evidence = {"receipt": receipt, "receipt_capture": receipt_capture,
                        "status_capture": status_capture, "normal_arrivals": len(arrivals)}
        except (KubernetesBindingError, OSError, TypeError, ValueError):
            diagnostics.append("KUBERNETES_RECORD_DELIVERY_EVIDENCE_UNAVAILABLE")
        event_read, event_artifacts, event_error = None, [], False
        if self.event_dependency_collector is not None:
            try:
                Path(workdir).mkdir(parents=True, exist_ok=True)
                event_read = self.event_dependency_collector(
                    environment_ref=env.ref().model_dump(mode='json'), target_sha256=self.expected_target,
                    session=session, output=Path(workdir)/'event-dependency')
                event_artifacts = _event_artifacts(event_read,
                    environment_ref=env.ref().model_dump(mode='json'), target_sha256=self.expected_target,
                    session=session, workdir=workdir)
            except (KubernetesBindingError, OSError, TypeError, ValueError):
                event_read, event_artifacts, event_error = None, [], True
                diagnostics.append('KUBERNETES_EVENT_READ_COLLECTOR_UNAVAILABLE')
        cleanup.extend(transport.report()["cleanup_errors"])
        if cleanup:
            evidence = None
        runtime_path = None
        hop_originals = None
        runtime_path_error = False
        if RUNTIME_PATH_OPTION in self.cfg:
            try:
                from guard.adapters.vllm_file_read_sensor import dependency
                from guard.runtime.bounded import strict_json
                raw = dependency(self.cfg[RUNTIME_PATH_OPTION], self.cfg[RUNTIME_PATH_PIN])
                runtime_path = validate_runtime_path(strict_json(raw, limit=512*1024), env=env,
                    target_sha256=self.expected_target, session=session, receipt=receipt, status=status,
                    segments=values['record_transport_segments']) if evidence else None
                if runtime_path is None:
                    raise ValueError
                if _HOP_ORIGINALS in self.cfg:
                    from guard.adapters.engine_provider import get_provider
                    reader=get_provider(env.engine.name).evidence_contract('runtime_record_hop_originals',env)
                    if not callable(reader):
                        raise ValueError('RUNTIME_HOP_ORIGINAL_READER_UNAVAILABLE')
                    hop_originals=reader(self.cfg[_HOP_ORIGINALS],self.cfg[_HOP_ORIGINALS_PIN],env=env,
                        target_sha256=self.expected_target,session=session,runtime_path=runtime_path)
            except (OSError, ValueError, TypeError, KeyError, UnboundLocalError):
                runtime_path_error = True
                diagnostics.append('KUBERNETES_RUNTIME_PATH_EVIDENCE_UNVERIFIED')
        path = Path(workdir) / "record_delivery.json"
        artifacts = event_artifacts if not cleanup else []
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(canonical_json({"evidence": evidence, "diagnostics": diagnostics,
                    **({'event_read': {'scope_sha256': event_read.scope_sha256,
                        'record': event_read.record, 'event_key': event_read.event_key,
                        'source_read_state': event_read.source_read_state}}
                       if event_read is not None else {}),
                    **({'runtime_path': runtime_path} if RUNTIME_PATH_OPTION in self.cfg else {}),
                    **({'hop_originals':hop_originals} if _HOP_ORIGINALS in self.cfg else {}),
                    "target_sha256": self.expected_target, "session": session,
                    "wire_protocol_verified": False, "sender_authenticated": False,
                    "wrong_peer_tested": False}))
            artifacts.append(DraftArtifact(name=path.name, path=path, collector=f"{self.name}/{self.version}"))
        except OSError:
            cleanup.append("KUBERNETES_RECORD_DELIVERY_ARTIFACT_UNAVAILABLE")
        normal_arrivals = evidence["normal_arrivals"] if evidence and not cleanup else 0
        return EvidenceDraft(status=ExecStatus.ABORTED if cleanup or runtime_path_error or event_error else ExecStatus.COMPLETED,
            data_origin=record_origin_ceiling(env.data_origin, local_example=(
                transport.process_observation_origin == DataOrigin.EXAMPLE.value
                or event_read is not None and event_read.data_origin == DataOrigin.EXAMPLE)),
            normal_control={"attempted": False, "succeeded": None},
            observations={
                **({'record_transport_event_read': {'value': {
                    'scope_sha256': event_read.scope_sha256, 'record': event_read.record,
                    'event_key': event_read.event_key, 'source_read_state': event_read.source_read_state} if not cleanup else None,
                    'collected': not bool(cleanup)}} if event_read is not None else {}),
                "record_transport_trials": {"value": [{"state": "normal_record_arrived", "scope": SOURCE,
                    "arrivals": normal_arrivals,
                    "event_line_relations":runtime_path['arrivals'] if runtime_path is not None else [],
                    "hop_relations":runtime_path['hop_captures'] if runtime_path is not None else [],
                    "hop_originals":hop_originals,"wire_and_sender_qualified":False}]
                    if normal_arrivals else None, "collected": normal_arrivals > 0},
                "record_transport_segments_planned": {"value": values["record_transport_segments"], "collected": True},
                "record_transport_segments_tested": {"value": [], "collected": True},
                "record_transport_sender_verified": {"value": False, "collected": True},
            },
            challenges=[{"step": step, "attempted": False} for step in check.challenge_steps],
            config={"target_sha256": self.expected_target, RECORD_DELIVERY_SESSION_OPTION: session,
                    **({'event_dependency': {'scope_sha256': event_read.scope_sha256,
                        'record': event_read.record, 'event_key': event_read.event_key}}
                       if event_read is not None else {}),
                    **({RUNTIME_PATH_PIN: self.cfg[RUNTIME_PATH_PIN]} if RUNTIME_PATH_OPTION in self.cfg else {}),
                    **({_HOP_ORIGINALS_PIN:self.cfg[_HOP_ORIGINALS_PIN]} if _HOP_ORIGINALS in self.cfg else {})},
            artifacts=artifacts, cleanup_errors=cleanup,
            abort_reason=("KUBERNETES_RECORD_DELIVERY_CAPTURE_INCOMPLETE" if cleanup else
                          'KUBERNETES_RUNTIME_PATH_EVIDENCE_UNVERIFIED' if runtime_path_error else
                          'KUBERNETES_EVENT_READ_COLLECTOR_UNAVAILABLE' if event_error else None),
            started_at=started, finished_at=utcnow())


def validate_runtime_path(value, *, env, target_sha256, session, receipt, status, segments):
    """Accept supplemental byte references only; never grant transport qualification."""
    fields = {'schema', 'environment_ref', 'target_sha256', 'session', 'delivery_sha256', 'status_sha256',
              'arrivals', 'sender_binding_sha256', 'segments_planned', 'hop_captures', 'gaps',
              'producer_authenticated', 'wire_protocol_verified', 'sender_authenticated', 'whole_scope_complete'}
    if (type(value) is not dict or set(value) != fields or value['schema'] != RUNTIME_PATH_SCHEMA
            or value['environment_ref'] != env.ref().model_dump(mode='json') or value['target_sha256'] != target_sha256
            or value['session'] != session or value['delivery_sha256'] != sha256_hex(canonical_json(receipt))
            or value['status_sha256'] != receipt['status_sha256'] or value['arrivals'] != receipt['arrivals']
            or value['segments_planned'] != segments
            or any(value[k] is not False for k in ('producer_authenticated', 'wire_protocol_verified',
                                                  'sender_authenticated', 'whole_scope_complete'))
            or type(value['gaps']) is not list or len(value['gaps']) > 128
            or any(type(gap) is not str or not re.fullmatch('[A-Za-z0-9_.:-]{1,128}', gap) for gap in value['gaps'])
            or type(value['hop_captures']) is not list or len(value['hop_captures']) > 512
            or value['sender_binding_sha256'] is not None and (type(value['sender_binding_sha256']) is not str
                or not _HEX64.fullmatch(value['sender_binding_sha256']))):
        raise ValueError('KUBERNETES_RUNTIME_PATH_EVIDENCE_INVALID')
    matching_arrivals(receipt, status, environment_ref=env.ref().model_dump(mode='json'),
        target_sha256=target_sha256, session=session, status_sha256=value['status_sha256'])
    fields = {'segment', 'event_key', 'source_line_sha256', 'arrival_line_sha256',
              'sender_binding_sha256', 'receiver_binding_sha256', 'capture_sha256', 'channel'}
    arrivals = {row['event_key']: row for row in receipt['arrivals']}
    seen = set()
    for row in value['hop_captures']:
        if (type(row) is not dict or set(row) != fields or type(row['segment']) is not str
                or row['segment'] not in segments
                or not all(type(row[k]) is str and _HEX64.fullmatch(row[k]) for k in fields - {'segment', 'channel'})
                or type(row['channel']) is not str or row['channel'] not in {'local-file', 'tls', 'unknown'} or row['event_key'] not in arrivals
                or (row['segment'], row['event_key']) in seen
                or any(row[k] != arrivals[row['event_key']][k] for k in ('source_line_sha256', 'arrival_line_sha256'))):
            raise ValueError('KUBERNETES_RUNTIME_PATH_EVIDENCE_INVALID')
        seen.add((row['segment'], row['event_key']))
    indexed={(row['segment'],row['event_key']):row for row in value['hop_captures']}
    for event_key in arrivals:
        previous=None
        for index,segment in enumerate(segments):
            row=indexed.get((segment,event_key))
            if row is None:
                previous=None
                continue
            if (index==0 and value['sender_binding_sha256'] is not None
                    and row['sender_binding_sha256']!=value['sender_binding_sha256']):
                raise ValueError('KUBERNETES_RUNTIME_PATH_SENDER_REFERENCE_MISMATCH')
            if previous is not None and previous['receiver_binding_sha256']!=row['sender_binding_sha256']:
                raise ValueError('KUBERNETES_RUNTIME_PATH_HOP_CHAIN_MISMATCH')
            previous=row
    return value
