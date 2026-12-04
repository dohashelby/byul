"""OBS-09·OBS-11 Kubernetes 전송. 원 log_integrity의 사례·분석·판정은 그대로 쓴다.

바뀌는 것은 세 가지뿐이다.
- 엔진 신원과 로깅 설정: Docker inspect 대신 검증된 엔진 Pod 사양(인자·리터럴 환경변수·이미지·시작 시각).
- 엔진 로그: `kubectl logs --timestamps --since-time`. 끝 시각은 줄의 시각으로 자른다.
  CRI 로그 계층(containerd)은 LF 앞의 CR 하나를 지운다(k3d 실측 2026-11-06). native formatter의 연속 표식이
  그 CR이므로, 시험 동안 `kubectl attach --quiet`로 받은 원 stdout 바이트를 CRI 줄과 한 줄씩 맞춰 쓴다.
  attach 줄에서 끝 CR 하나를 뗀 값이 CRI 줄과 같고 그 위치가 한 곳뿐일 때만 CRI 시각 + attach 바이트로 잇는다.
  맞추지 못하면 CRI 줄만 두고 수집 불완전으로 남긴다(경계를 추정하지 않는다).
- OBS-11 상태 기록: 소유 probe Pod의 고정 위치 파일.
"""
from __future__ import annotations

from copy import copy
from datetime import datetime
import hashlib
import json
from pathlib import Path
import re
import time

from guard.configuration import COLLECTION_DEPENDENCIES_OPTION, COLLECTION_STATUS_SNAPSHOT_OPTION
from guard.models import DataOrigin, ExecStatus, ORIGIN_STRENGTH, canonical_json, sha256_hex, utcnow
from guard.runtime.kubernetes_http import LOG_INTEGRITY_PROFILE, KubernetesBindingError, KubernetesHTTP
from . import log_collection_gap
from . import obs11_verified_scope
from .base import DraftArtifact
from .http_common import Ctx, request_model
from .kubernetes_lifecycle_capture import KubernetesCaptureError, KubernetesLifecycleReader
from .log_integrity import _ENV, LogIntegrityExecutor, _pinned_image
from .log_integrity_parser import MAX_CAPTURE_BYTES
from .owned_capture import EXTENDED_RECORDING_PROFILE, _FILE_READER, strict_json

_SETTINGS = {"target", "kubectl_binary", "request_timeout", "max_duration_seconds", "max_total_requests", COLLECTION_DEPENDENCIES_OPTION,
             "max_id_bytes", "max_events", "endpoint", COLLECTION_STATUS_SNAPSHOT_OPTION}
_STAMP = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})) ")
ATTACH_SETTLE_SECONDS = 1.0
SOURCE_PROFILE = "kubernetes-cri-time-attach-bytes-v1"
_STATUS_CAP = 512 * 1024


class _CollectionStatusReader(KubernetesLifecycleReader):
    def __init__(self, transport, target, session, name):
        if (transport.profile != LOG_INTEGRITY_PROFILE or transport.target_sha256 != sha256_hex(canonical_json(target))
                or name not in {"collection-status.json", "record-delivery.json"}):
            raise KubernetesCaptureError()
        binding = {"context": transport.binding["context"], "run_id": transport.binding["run_id"],
                   "engine": transport.binding["probe"]}
        self._initialize(binding, target, {"session": session}, binary=transport.binary, duration=30,
                         runner=transport.runner)
        self.transport = transport
        self.deadline = min(self.deadline, transport.deadline)
        self.file_read_limit = _STATUS_CAP
        self.file_read_profile = EXTENDED_RECORDING_PROFILE
        self.path = f"/guard-collection/data/{self.session}/{name}"

    def _owner(self, timeout):
        # Reuse the original engine/probe binding checks under this read's budget.
        # The shallow copy keeps the same transport runner, lock and cleanup list.
        transport = copy(self.transport)
        transport.deadline = min(transport.deadline, transport.clock() + timeout)
        transport._verify()
        return self.binding["engine"]

    def _program(self, container, argv, max_bytes):
        if (container != self.binding["engine"]["container"] or max_bytes != _STATUS_CAP * 2
                or argv != ["python3", "-c", _FILE_READER, self.path, str(_STATUS_CAP)]):
            raise KubernetesCaptureError()
        return "file"


def read_collection_file(transport, target, session, name, cleanup, *, retain_original=False):
    reader = _CollectionStatusReader(transport, target, session, name)
    role = reader.binding["engine"]
    try:
        raw, proof = reader.read_file(reader, target, container=role["container"], image=role["image"],
                                     path=reader.path, max_bytes=_STATUS_CAP)
        if proof.get("owner_binding_verified") is not True or reader.gap:
            raise KubernetesCaptureError()
        document = strict_json(raw, limit=_STATUS_CAP)
        receipt = {"file_sha256": proof["capture_sha256"], "file_bytes": proof["bytes"],
                   "owner_binding_verified": True}
        if retain_original:
            if len(raw) != receipt["file_bytes"] or sha256_hex(raw) != receipt["file_sha256"]:
                raise KubernetesCaptureError()
            receipt["scope"] = {
                "target_sha256": transport.target_sha256, "run_id": transport.binding["run_id"],
                "collection_session": session,
                "engine_generation_sha256": sha256_hex(canonical_json(transport.binding["engine"])),
                "probe_generation_sha256": sha256_hex(canonical_json(role)),
            }
            return document, receipt, raw
        return document, receipt
    finally:
        if reader.report().get("parent_cleanup_unverified"):
            cleanup.append("COLLECTION_STATUS_PARENT_CLEANUP_UNVERIFIED")


def _read_collection_status(ctx, session):
    document, receipt, original = read_collection_file(
        ctx.cprobe, ctx._collection_target, session, "collection-status.json",
        ctx._collection_status_cleanup, retain_original=True)
    ctx._collection_status_original = original
    return document, receipt


def _snapshot_target(raw, env):
    target = strict_json(raw)
    if (type(target) is not dict or target.get("lab") is not False
            or target.get("environment_ref") != env.ref().model_dump(mode="json")):
        raise ValueError("KUBERNETES_LOG_INTEGRITY_CONFIGURATION_INVALID")
    return target


def snapshot_target_sha256(raw, env):
    """Hash a bounded saved OBS-11 declaration in the exact environment scope."""
    return sha256_hex(canonical_json(_snapshot_target(raw, env)))


def align_attach(lines, attach_raw):
    """CRI 줄(시각 포함, LF 끝)과 attach stdout 바이트를 맞춘다. (잇은 텍스트 또는 None, 진단)."""
    diag = {"profile": SOURCE_PROFILE, "cri_lines": len(lines), "attach_lines": None, "offsets": 0, "aligned": False,
            "cr_restored_lines": 0}
    if type(attach_raw) is not bytes or not lines:
        diag["reason"] = "attach stdout or CRI window lines unavailable"
        return None, diag
    decoded = attach_raw.decode("utf-8", "replace")
    physical = decoded.split("\n")[:-1]  # 끝나지 않은 마지막 조각은 쓰지 않는다
    diag["attach_lines"] = len(physical)
    stamped = []
    for line in lines:
        found = _STAMP.match(line)
        if found is None or not line.endswith("\n"):
            diag["reason"] = "CRI window line without time or LF"
            return None, diag
        stamped.append((line[:found.end()], line[found.end():-1]))
    normal = [item[:-1] if item.endswith("\r") else item for item in physical]
    width = len(stamped)
    offsets = [k for k in range(len(normal) - width + 1)
               if all(normal[k + i] == stamped[i][1] for i in range(width))]
    diag["offsets"] = len(offsets)
    if len(offsets) != 1:
        diag["reason"] = "CRI window lines are not one contiguous run of attach stdout lines"
        return None, diag
    start = offsets[0]
    merged = [stamp + physical[start + i] + "\n" for i, (stamp, _) in enumerate(stamped)]
    diag["aligned"] = True
    diag["cr_restored_lines"] = sum(1 for i in range(width) if physical[start + i] != stamped[i][1])
    return "".join(merged), diag


def _instant(value):
    text = value.replace("Z", "+00:00")
    head, _, rest = text.partition(".")
    if not rest:
        return datetime.fromisoformat(text), ""
    digits = re.match(r"\d+", rest).group()
    # Keep the sub-microsecond fraction for ordering. Removing trailing zeroes
    # lets lexical comparison treat omitted and explicit zero digits alike.
    text = head + "." + digits[:6] + rest[len(digits):]
    return datetime.fromisoformat(text), digits[6:].rstrip("0")


class KubernetesLogIntegrityExecutor(LogIntegrityExecutor):
    version = "0.3.1+k8s.2"

    def __init__(self, cfg, *, runner=None, environ=None, expected_target_sha256=None):
        super().__init__(cfg, environ=environ, docker=object(), capture=None)
        self._kubectl_runner = runner
        self._expected_target_sha256 = expected_target_sha256

    def validate_policy(self, check, values):
        if type(self.cfg) is not dict or set(self.cfg) - _SETTINGS:
            raise ValueError("KUBERNETES_LOG_INTEGRITY_CONFIGURATION_INVALID")
        if COLLECTION_STATUS_SNAPSHOT_OPTION in self.cfg:
            from .run_binding import stages_for

            if (self.cfg[COLLECTION_STATUS_SNAPSHOT_OPTION] is not True
                    or check.id != "OBS-11" or check.executor != self.name
                    or check.collection_profile != log_collection_gap.PROFILE or stages_for(check) != (2,)):
                raise ValueError("KUBERNETES_LOG_INTEGRITY_CONFIGURATION_INVALID")
        if COLLECTION_DEPENDENCIES_OPTION in self.cfg and self.cfg.get(COLLECTION_STATUS_SNAPSHOT_OPTION) is not True:
            raise ValueError("COLLECTION_DEPENDENCY_SCOPE_INVALID")
        if getattr(check, "collection_profile", None) == log_collection_gap.PROFILE:
            log_collection_gap.validate_policy(values)  # 상태 기록 위치는 probe Pod 고정 경로라 컨테이너 설정이 없다
            if COLLECTION_DEPENDENCIES_OPTION in self.cfg:
                log_collection_gap.validate_dependencies(self.cfg[COLLECTION_DEPENDENCIES_OPTION], records=values["required_records"])
            return
        super().validate_policy(check, values)

    def _transport(self, target, env):
        return KubernetesHTTP(target, env, duration=self.cfg.get("max_duration_seconds", 300),
            binary=self.cfg.get("kubectl_binary", "kubectl"), runner=self._kubectl_runner, profile=LOG_INTEGRITY_PROFILE)

    def _collection_target(self, env, *, expected_target_sha256=None):
        from guard.adapters.vllm_file_read_sensor import dependency

        snapshot = COLLECTION_STATUS_SNAPSHOT_OPTION in self.cfg
        pins = [pin for pin in (expected_target_sha256, self._expected_target_sha256) if pin is not None]
        if snapshot and not pins:
            raise ValueError
        raw = dependency(self.cfg["target"], None)
        target = _snapshot_target(raw, env) if snapshot else strict_json(raw)
        if type(target) is not dict:
            raise ValueError
        digest = sha256_hex(canonical_json(target))
        if any(pin != digest for pin in pins):
            raise ValueError
        return target

    def prepared_collection_status(self, check, env, values, *, expected_target_sha256=None):
        """Validate the saved OBS-11 target and session before any status collection."""
        if check.id != "OBS-11" or check.collection_profile != log_collection_gap.PROFILE:
            raise ValueError("KUBERNETES_LOG_INTEGRITY_CONFIGURATION_INVALID")
        self.validate_policy(check, values)
        try:
            float(self.cfg.get("request_timeout", 30))
            target = self._collection_target(env, expected_target_sha256=expected_target_sha256)
        except (KeyError, TypeError, ValueError, OverflowError, OSError):
            raise ValueError("KUBERNETES_LOG_INTEGRITY_CONFIGURATION_INVALID") from None
        try:
            transport = self._transport(target, env)
        except KubernetesBindingError as error:
            raise ValueError(str(error)) from None
        request_model(env, target, transport=transport)

    def run(self, check, env, policy_values, adapter, workdir):
        status_profile = getattr(check, "collection_profile", None) == log_collection_gap.PROFILE
        try:
            if adapter is None:
                raise ValueError
            self.validate_policy(check, policy_values)
            if status_profile:
                target = self._collection_target(env)
            else:
                target = json.loads(Path(self.cfg["target"]).read_text(encoding="utf-8"))
                if self._expected_target_sha256 is not None and sha256_hex(canonical_json(target)) != self._expected_target_sha256:
                    raise ValueError
        except (KeyError, TypeError, ValueError, OSError):
            raise ValueError("KUBERNETES_LOG_INTEGRITY_CONFIGURATION_INVALID") from None
        transport = self._transport(target, env)
        view = {k: v for k, v in target.items() if k != "gateway"}
        view["origins"] = {"trusted": {"network": "kubernetes-probe"}, "external": {"network": "kubernetes-probe"}}
        view["run_id"] = target["kubernetes"]["run_id"]
        ctx = Ctx(check=check, env=env, adapter=adapter, target=view, policy_values=policy_values,
                  timeout=float(self.cfg.get("request_timeout", 30)), allow_mutating=False, keys={}, secrets=[],
                  cprobe=transport, workdir=workdir, started=utcnow())
        if status_profile:
            ctx._collection_target = target
            ctx._collection_status_cleanup = []
            ctx._collection_status_original = None
            ctx._collection_witness_review = None
        draft = self._finish(ctx)
        draft.cleanup_errors.extend(transport.report()["cleanup_errors"])
        if transport.injected:
            draft.data_origin = DataOrigin.EXAMPLE
        if status_profile:
            draft.cleanup_errors.extend(ctx._collection_status_cleanup)
            if ctx._collection_witness_review is not None:
                review, receipts = ctx._collection_witness_review
                originals = {obs11_verified_scope.ARTIFACT: canonical_json(review), **receipts}
                for name, raw in originals.items():
                    path = workdir / name
                    try:
                        with path.open("xb") as stream:
                            stream.write(raw)
                    except OSError:
                        draft.cleanup_errors.append("COLLECTION_WITNESS_ORIGINAL_UNAVAILABLE")
                    else:
                        draft.artifacts.append(DraftArtifact(name=name, path=path, collector=f"{self.name}/{self.version}"))
                draft.data_origin = DataOrigin.EXAMPLE
            if ctx._collection_status_available and ctx._collection_status_original is not None:
                name = log_collection_gap.STATUS_ORIGINAL_ARTIFACT
                path = workdir / name
                try:
                    with path.open("xb") as stream:
                        stream.write(ctx._collection_status_original)
                except OSError:
                    draft.cleanup_errors.append("COLLECTION_STATUS_ORIGINAL_UNAVAILABLE")
                else:
                    draft.artifacts.append(DraftArtifact(name=name, path=path, collector=f"{self.name}/{self.version}"))
            if COLLECTION_DEPENDENCIES_OPTION in self.cfg:
                name = log_collection_gap.DEPENDENCY_ARTIFACT
                path = workdir / name
                try:
                    with path.open("xb") as stream:
                        stream.write(canonical_json(ctx._collection_dependency_projection))
                except OSError:
                    draft.cleanup_errors.append("COLLECTION_DEPENDENCY_ARTIFACT_UNAVAILABLE")
                else:
                    draft.artifacts.append(DraftArtifact(name=name, path=path, collector=f"{self.name}/{self.version}"))
            if not ctx._collection_status_available or draft.cleanup_errors:
                draft.status = ExecStatus.ABORTED
                draft.abort_reason = draft.abort_reason or "COLLECTION_STATUS_UNAVAILABLE"
                draft.data_origin = min(draft.data_origin, DataOrigin.DECLARED, key=ORIGIN_STRENGTH.get)
        return draft

    def _snapshot(self, ctx, launch, deadline):
        """원 Docker 조건과 같은 항목을 Pod 사양으로 확인한다. Pod 소유·run 표식은 전송 바인딩이 이미 검증한다."""
        try:
            if deadline <= time.monotonic():
                return None
            actual = ctx.cprobe.engine_log_identity()
            environ, argv, expected = actual["env"], actual["argv"], ctx.env.engine.image_digest
            digest = expected.rsplit("@", 1)[-1] if _pinned_image(expected) else None
            image_id = actual["image_id"]
            launch_argv = launch.get("argv")
            if (digest is None or ctx.target["engine"].get("image_digest") != expected or actual["image"] != expected
                    or type(image_id) is not str or not image_id.endswith("@" + digest)
                    or not actual["container_id"] or not actual["started_at"]
                    or type(launch_argv) is not list or argv[-len(launch_argv):] != launch_argv
                    or argv.count("--enable-log-requests") != 1 or argv.count("--max-log-len") != 1
                    or argv.index("--max-log-len") + 1 >= len(argv) or argv[argv.index("--max-log-len") + 1] != "512"
                    or "--log-config-file" in argv or "--disable-log-requests" in argv or "--logging-config" in argv
                    or ("--log-level" in argv and (argv.count("--log-level") != 1 or argv.index("--log-level") + 1 >= len(argv)
                        or argv[argv.index("--log-level") + 1] != "INFO"))
                    or any(environ.get(key) != value for key, value in _ENV.items())
                    or environ.get("VLLM_LOGGING_CONFIG_PATH") not in (None, "")):
                return None
            return {"container_id": actual["container_id"], "started_at": actual["started_at"],
                    "image": expected, "image_id": image_id, "image_repo_digest_verified": True,
                    "logging_profile": "request-info-v1", "logging_controls_verified": True}
        except (KubernetesBindingError, KeyError, TypeError, ValueError):
            return None

    def _read(self, ctx, since, until, deadline, *, cri_only=False):
        """kubectl 출력의 줄 시각으로 [since, until] 밖을 버린다. 시각 없는 줄이 있으면 불완전으로 둔다."""
        if deadline <= time.monotonic():
            return {"text": "", "returncode": None, "truncated": False, "error": "capture deadline exhausted"}
        try:
            result = ctx.cprobe.engine_logs(since, MAX_CAPTURE_BYTES)
            raw, pipe = result["stdout_bytes"], result.get("capture") or {}
            decoded = raw.decode("utf-8", "replace")
            kept, unstamped = [], False
            start, end = _instant(since), _instant(until)
            # 런타임은 \n 단위로만 시각을 붙인다. \r은 메시지 안의 내용이므로 나누지 않는다(OBS-09가 보는 경계다).
            segments = decoded.split("\n")
            lines = [segment + "\n" for segment in segments[:-1]] + ([segments[-1]] if segments[-1] else [])
            for line in lines:
                found = _STAMP.match(line)
                if found is None:
                    unstamped = unstamped or bool(line.strip()); continue
                if start <= _instant(found.group(1)) <= end:
                    kept.append(line)
            attached = self._stop_attach()
            source = {"cri_raw_bytes": len(raw), "cri_raw_sha256": hashlib.sha256(raw).hexdigest(),
                      "attach_capture": (attached or {}).get("capture")}
            merged, diag = (align_attach(kept, attached["stdout_bytes"]) if attached is not None
                            else (None, {"profile": SOURCE_PROFILE, "aligned": False, "reason": "attach stream unavailable"}))
            attach_ok = bool(attached is not None and attached.get("returncode") == 0
                             and (attached.get("capture") or {}).get("complete") is True)
            if merged is not None and not attach_ok:
                merged, diag = None, {**diag, "aligned": False, "reason": "attach stream incomplete"}
            cri_stderr = bool((result.get("stderr_bytes") or b"").strip())
            attach_stderr = (attached or {}).get("stderr_bytes", b"").strip()
            if cri_only and attached is not None and not attach_ok:
                normalized = attach_stderr.lower()
                source["attach_permission_denied"] = b"forbidden" in normalized and b"pods/attach" in normalized
            source.update(alignment=diag)
            self._source = source
            text = merged if merged is not None else "".join(kept)
            data = text.encode("utf-8")
            retained = attached["stdout_bytes"] if merged is not None else raw
            return {"text": text, "stderr_text": "", "returncode": result["returncode"],
                    "truncated": len(raw) >= MAX_CAPTURE_BYTES or bool(pipe.get("truncated")),
                    "timed_out": bool(pipe.get("timed_out")),
                    "source_complete": pipe.get("complete") is True and not unstamped and merged is not None,
                    **({"cri_window_complete": pipe.get("complete") is True and not unstamped,
                        "cri_stderr_present": cri_stderr} if cri_only else {}),
                    "pipe_capture": pipe, "decoded_stdout_bytes": len(data), "decoded_stdout_sha256": hashlib.sha256(data).hexdigest(),
                    "raw_retained_bytes": len(retained), "raw_retained_sha256": hashlib.sha256(retained).hexdigest(),
                    "stderr_present": cri_stderr or bool(attach_stderr),
                    "window": {"since": since, "until": until},
                    "error": "kubectl logs read failed" if result["returncode"] else None,
                    "encoding": ("kubectl logs --timestamps line times joined to kubectl attach stdout bytes by exact"
                                 " one-trailing-CR line alignment, decoded as UTF-8 and clipped to the window by line time"
                                 if merged is not None else
                                 "kubectl logs --timestamps bytes decoded as UTF-8 and clipped to the window by line time;"
                                 " CRI removed one CR before each LF, so native boundaries are incomplete")}
        except Exception:
            self._stop_attach()
            return {"text": "", "returncode": None, "truncated": False, "error": "NATIVE_CAPTURE_UNAVAILABLE"}

    def _stop_attach(self):
        stream, self._attach = getattr(self, "_attach", None), None
        if stream is None:
            return None
        try:
            time.sleep(ATTACH_SETTLE_SECONDS)  # 마지막 시험 줄이 attach 스트림에 닿을 시간
            return stream.stop()
        except Exception:
            return None

    def collect(self, ctx):
        if getattr(ctx.check, "collection_profile", None) != log_collection_gap.PROFILE:
            self._source = {"alignment": {"profile": SOURCE_PROFILE, "aligned": False, "reason": "capture not reached"}}
            try:
                self._attach = ctx.cprobe.engine_attach(MAX_CAPTURE_BYTES)
            except Exception:
                self._attach = None
            try:
                obs, normal, steps, summary = super().collect(ctx)
            finally:
                if self._stop_attach() is not None:  # _read에 닿지 못한 경로의 정리
                    self._source["alignment"]["reason"] = "attach stopped without a CRI window read"
            summary["kubernetes_source"] = self._source
            return obs, normal, steps, summary
        # OBS-11: 원 log_collection_gap의 기록 검증·판정을 그대로 쓰고 읽기만 probe Pod로 바꾼다.
        self.version = log_collection_gap.VERSION + "+k8s.2"
        values = ctx.policy_values
        packet, capture_receipt, diagnostics, result = None, None, [], None
        try:
            document, capture_receipt = _read_collection_status(ctx, values["collection_session"])
            packet = log_collection_gap.validate_record(document, environment_ref=ctx.env.ref().model_dump(mode="json"),
                                                        session=values["collection_session"])
            if (getattr(ctx, "_collection_status_original", None) is not None
                    and any(row["record"] not in values["required_records"] for row in packet["events"])):
                ctx._collection_status_original = None
                diagnostics.append("COLLECTION_STATUS_OUTSIDE_REQUIRED_RECORDS")
            result = log_collection_gap.evaluate(packet, values)
        except Exception:
            diagnostics.append("COLLECTION_STATUS_UNAVAILABLE")
        collected = result is not None
        ctx._collection_status_available = collected
        if COLLECTION_DEPENDENCIES_OPTION in self.cfg:
            ctx._collection_dependency_projection = log_collection_gap.dependency_projection(
                packet if collected else None, self.cfg[COLLECTION_DEPENDENCIES_OPTION])
        obs = {"collection_gap_violations": {"value": result and result["violations"], "collected": collected},
               "collection_records_unverified": {"value": result and result["unverified"], "collected": collected},
               "collection_records_missing": {"value": result and result["missing"], "collected": collected},
               "collection_normal_arrivals": {"value": result and result["normal"], "collected": collected},
               "collection_producer_authenticated": {"value": False, "collected": True},
               "collection_independent_event_verified": {"value": False, "collected": True}}
        # Issue the capture receipt only after validating the environment and session in the packet.
        summary = {"profile": log_collection_gap.PROFILE, "diagnostic_codes": diagnostics,
                   "record_sha256": sha256_hex(canonical_json(packet)) if packet is not None else None,
                   "file_sha256": capture_receipt["file_sha256"] if capture_receipt is not None else None,
                   "capture_receipt": capture_receipt if collected else None,
                   "source": "owned probe Pod /guard-collection/data/<session>/collection-status.json",
                   "selected_record_timeline": log_collection_gap.selected_record_timeline(
                       packet, values["required_records"]) if collected else None,
                   "notice_timing": log_collection_gap.notice_timing(packet, values) if collected else [],
                   "producer_authenticated": False, "independent_event_verified": False,
                   "fixture": {"profile": log_collection_gap.PROFILE,
                               "schema": packet["schema"] if collected else log_collection_gap.SCHEMA}}
        normal = {"attempted": collected, "succeeded": None, "detail": "상태 기록의 정상 도착은 생산자 미인증 주장이다."}
        attempted = [False] * len(ctx.check.challenge_steps)
        original = getattr(ctx, "_collection_status_original", None)
        if collected and original is not None and len(attempted) == 3 and obs11_verified_scope.witness_bound():
            try:
                closed = obs11_verified_scope.verified_review(
                    environment=ctx.env.ref(), target_sha256=ctx.cprobe.target_sha256,
                    session=values["collection_session"], packet=packet, raw=original, values=values,
                    dependencies=self.cfg.get(COLLECTION_DEPENDENCIES_OPTION), workdir=ctx.workdir)
            except (KeyError, TypeError, ValueError, OSError):
                diagnostics.append("COLLECTION_AUTHENTICATED_WITNESS_UNVERIFIED")
            else:
                if closed is not None:
                    ctx._collection_witness_review = closed
                    review, _ = closed
                    witnessed = review["witness"]
                    outcomes = review["dependencies"]
                    authentic = witnessed["collection_producer_authenticated"]
                    independent = witnessed["collection_independent_event_verified"]
                    for key in ("collection_producer_authenticated", "collection_independent_event_verified"):
                        obs[key] = {"value": witnessed["observations"][key], "collected": True}
                    summary.update(producer_authenticated=authentic, independent_event_verified=independent,
                                   verified_witness_review_sha256=review["review_sha256"])
                    if witnessed["access_producer_authenticated"] and witnessed["access_independent_event_verified"]:
                        required = set(values["required_records"])
                        settled = {"PASS_WITHHELD", "CONFIRMED_FAILURE_RETAINED", "PASS_WITH_REQUIRED_OBSERVATION_MISSING"}
                        unknown = set(witnessed["observations"]["collection_records_unverified"])
                        unknown.update(record for record in required if outcomes.get(record) not in settled)
                        violations = [*result["violations"], *witnessed["observations"]["collection_gap_violations"]]
                        violations.extend({"record": record, "reason": "dependent_test_passed_without_record"}
                                          for record, outcome in outcomes.items() if outcome == "PASS_WITH_REQUIRED_OBSERVATION_MISSING")
                        obs.update(collection_gap_violations={"value": violations, "collected": True},
                                   collection_records_unverified={"value": sorted(unknown), "collected": True},
                                   collection_normal_arrivals={"value": witnessed["observations"]["collection_normal_arrivals"],
                                                               "collected": True})
                        normal = {"attempted": True, "succeeded": True if witnessed["normal_control_verified"] else None,
                                  "detail": "독립 관리 요청과 같은 실행의 기록 도착을 대조했다."}
                        if authentic and independent:
                            attempted = (True, True, witnessed["notice_receiver_correlated"] and required <= outcomes.keys()
                                         and all(outcomes[record] in settled for record in required))
        return obs, normal, [{"step": step, "attempted": done}
                             for step, done in zip(ctx.check.challenge_steps, attempted, strict=True)], summary
