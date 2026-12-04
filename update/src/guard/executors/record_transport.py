"""PLT-09: 기록 전송 구간별 TLS 핸드셰이크와 잘못된 상대 거부를 소유 컨테이너에서 관측한다.

자격 원문은 쓰지 않는다. 구간에 송신자 인증서(`client_cert`·`client_key` 경로)가 선언되지 않으면
연결 시험은 핸드셰이크까지이며 기록을 보내지 않는다. 그때 실제 송신 도구의 동작과 sink 수신은
이 수집으로 확인되지 않는다.

송신자 인증서가 선언된 구간(2026-12-01, lab 수집기·저장소)은 두 가지를 더 본다.
- 인증서를 낸 송신자가 시험 기록 한 줄을 보내고 수신자가 같은 nonce로 확인하는지(전달)
- 인증서 없는 송신자를 수신자가 거부하는지(송신자 확인)
기록 내용은 매번 새 nonce이고 업무 기록을 보내지 않는다.
"""
from __future__ import annotations

import re
import secrets
import math

from guard.models import DataOrigin, ExecStatus, canonical_json, sha256_hex, utcnow
from guard.runtime.docker import Docker
from .base import EvidenceDraft
from .owned_helper import run_helper

PROFILE = "record-transport-segments-v1"
VERSION = "0.3.2"
_NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}")
_TLS_VERSION = re.compile(r"TLSv[0-9]+(?:\.[0-9]+)?")
_NONCE = re.compile(r"[0-9a-f]{32}")
# The receiver answers one record line with this acknowledgement (lab collector/sink protocol).
RECORD_PREFIX, ACK_PREFIX = "guard-record ", "guard-ack "
_PROBE = r'''
import json,socket,ssl,sys
host,port,name,wrong,ca,timeout,cert,key,nonce=sys.argv[1:10];port=int(port);timeout=float(timeout)
def attempt(server,client):
 sock=socket.create_connection((host,port),timeout)
 try:
  context=ssl.create_default_context(cafile=ca or None)
  if client:context.load_cert_chain(cert,key)
  with context.wrap_socket(sock,server_hostname=server) as tls:
   out=dict(tcp=True,tls=True,version=tls.version())
   if cert:
    try:
     tls.sendall(('guard-record '+nonce+'\n').encode())
     out['delivered']=tls.recv(64)==('guard-ack '+nonce+'\n').encode()
    except ssl.SSLError as error:
     if not client and error.reason in ('TLSV13_ALERT_CERTIFICATE_REQUIRED','SSLV3_ALERT_HANDSHAKE_FAILURE','TLSV1_ALERT_UNKNOWN_CA'):
      return dict(tcp=True,tls=False,reason='client_rejected')
     out['delivered']=False
    except OSError:out['delivered']=False
   return out
 except ssl.SSLCertVerificationError:return dict(tcp=True,tls=False,reason='peer_rejected')
 except ssl.SSLError as error:
  if not client and error.reason in ('TLSV13_ALERT_CERTIFICATE_REQUIRED','SSLV3_ALERT_HANDSHAKE_FAILURE','TLSV1_ALERT_UNKNOWN_CA'):
   return dict(tcp=True,tls=False,reason='client_rejected')
  return dict(tcp=True,tls=False,reason='no_tls')
 finally:sock.close()
def safe(server,client=True):
 try:return attempt(server,client)
 except OSError:return dict(tcp=False,tls=False,reason='unreachable')
result=dict(expected=safe(name,bool(cert)),wrong=safe(wrong,bool(cert)))
if cert:result['anonymous']=safe(name,False)
print(json.dumps(result,sort_keys=True,separators=(',',':')))
'''


def validate_policy(values):
    names = values.get("record_transport_segments") if type(values) is dict else None
    required = values.get("record_tls_required_segments") if type(values) is dict else None
    if (type(names) is not list or not 1 <= len(names) <= 8 or len(set(map(str, names))) != len(names)
            or any(type(n) is not str or not _NAME.fullmatch(n) for n in names)):
        raise ValueError("RECORD_TRANSPORT_POLICY_INVALID")
    if type(required) is not list or any(type(n) is not str or n not in names for n in required):
        raise ValueError("RECORD_TRANSPORT_POLICY_INVALID")


def _segments(cfg, names):
    rows = cfg.get("record_segments")
    if type(rows) is not list or len(rows) != len(names):
        raise ValueError("RECORD_TRANSPORT_CONFIGURATION_INVALID")
    for row in rows:
        if (type(row) is not dict or type(row.get("name")) is not str
                or set(row) - {"name", "container", "host", "port", "server_name", "wrong_server_name", "ca_file",
                               "client_cert", "client_key"}
                or any(type(row.get(k)) is not str or not row[k] for k in ("container", "host", "server_name", "wrong_server_name"))
                or type(row.get("port")) is not int or not 1 <= row["port"] <= 65535
                or row["server_name"] == row["wrong_server_name"]
                or any(type(row[k]) is not str or not row[k].startswith('/') or '\x00' in row[k]
                       for k in ('ca_file', 'client_cert', 'client_key') if k in row)
                or ("client_cert" in row) != ("client_key" in row)
                or any(type(row[k]) is not str or not row[k] for k in ("client_cert", "client_key") if k in row)):
            raise ValueError("RECORD_TRANSPORT_CONFIGURATION_INVALID")
    if {row["name"] for row in rows} != set(names):
        raise ValueError("RECORD_TRANSPORT_CONFIGURATION_INVALID")
    return rows


def _attempt_state(receipt: object) -> str | None:
    if type(receipt) is not dict:
        return None
    tcp, tls = receipt.get("tcp"), receipt.get("tls")
    if type(tcp) is not bool or type(tls) is not bool:
        return None
    if tls:
        version = receipt.get("version")
        if (tcp and set(receipt) - {"delivered"} == {"tcp", "tls", "version"}
                and type(receipt.get("delivered", False)) is bool
                and type(version) is str and _TLS_VERSION.fullmatch(version)):
            return "protected"
        return None
    if set(receipt) == {"tcp", "tls", "reason"}:
        reason = receipt["reason"]
        if tcp and reason in ("peer_rejected", "no_tls", "client_rejected"):
            return reason
        if not tcp and reason == "unreachable":
            return reason
    return None


def _sender_state(reply, state):
    """Lab segments with a declared sender certificate: delivery and refusal of an anonymous sender."""
    expected, anonymous = reply.get("expected"), reply.get("anonymous")
    anonymous_state = _attempt_state(anonymous)
    if anonymous_state is None:
        return None, None
    delivered = state == "protected" and expected.get("delivered") is True
    if anonymous_state == "protected" and anonymous.get("delivered") is True:
        return "anonymous_accepted", delivered
    if anonymous_state == "unreachable":
        return None, delivered
    return ("verified" if delivered and anonymous_state == "client_rejected" else None), delivered


def classify(row, reply, required):
    if type(reply) is not dict or set(reply) - {"expected", "wrong", "anonymous"}:
        return None
    if ("anonymous" in reply) != ("client_cert" in row):
        return None
    expected = reply.get("expected")
    state = _attempt_state(expected)
    wrong_state = _attempt_state(reply.get("wrong"))
    if state == "client_rejected" or wrong_state == "client_rejected" or state is None and wrong_state is None:
        return None
    trial = {"name": row["name"], "state": state, "tls_required": required,
             "tls_version": expected["version"] if state == "protected" else None,
             "wrong_peer_state": "accepted" if wrong_state == "protected" else wrong_state,
             "endpoint_sha256": sha256_hex(canonical_json([row["host"], row["port"], row["server_name"]]))}
    if "client_cert" in row:
        trial["sender_state"], trial["record_delivered"] = _sender_state(reply, state)
    return trial


def project(rows):
    # A TLS peer rejection verifies refusal. Anonymous acceptance is a missing sender check.
    unprotected = [r["name"] for r in rows if r["tls_required"] and r["state"] == "no_tls"]
    wrong = [r["name"] for r in rows if r["tls_required"] and r["wrong_peer_state"] == "accepted"]
    unknown = [r["name"] for r in rows if "unreachable" in (r["state"], r["wrong_peer_state"])]
    return unprotected, wrong, unknown


def run(check, env, values, cfg, *, docker=None):
    started = utcnow()
    validate_policy(values)
    names = values["record_transport_segments"]
    segments = _segments(cfg, names)
    timeout = cfg.get("connect_timeout", 3)
    if type(timeout) not in (int, float) or not math.isfinite(timeout) or not 0 < timeout <= 10:
        raise ValueError("RECORD_TRANSPORT_CONFIGURATION_INVALID")
    docker = docker or Docker("rectls" + sha256_hex(started.isoformat().encode())[:8])
    rows, diagnostics = [], []
    for row in segments:
        nonce = secrets.token_hex(16)
        try:
            reply = run_helper(docker, row["container"], _PROBE,
                [row["host"], row["port"], row["server_name"], row["wrong_server_name"], row.get("ca_file", ""), timeout,
                 row.get("client_cert", ""), row.get("client_key", ""), nonce],
                timeout=6 * timeout + 5, max_bytes=4096)
            trial = classify(row, reply, row["name"] in values["record_tls_required_segments"])
        except Exception:
            diagnostics.append("RECORD_TRANSPORT_SEGMENT_UNAVAILABLE")
            continue
        if trial is not None:
            if 'client_cert' in row:
                trial['record_nonce_sha256'] = sha256_hex(nonce.encode('ascii'))
            rows.append(trial)
        if trial is None or trial["state"] is None or trial["wrong_peer_state"] is None:
            diagnostics.append("RECORD_TRANSPORT_SEGMENT_UNAVAILABLE")
    unprotected, wrong, unknown = project(rows)
    tested = [r["name"] for r in rows
              if r["state"] not in (None, "unreachable") and r["wrong_peer_state"] not in (None, "unreachable")]
    # Record the synthetic sender comparison separately from the deployed sender check.
    lab_senders = all("client_cert" in row for row in segments)
    lab_sender_verified = (lab_senders and len(rows) == len(segments)
                           and all(r.get("sender_state") == "verified" for r in rows))
    delivered = [r.get("record_delivered") for r in rows] if lab_senders else []
    normal = None if not lab_senders or len(rows) != len(segments) or None in delivered else all(delivered)
    observations = {
        "record_transport_trials": {"value": rows, "collected": True},
        "record_transport_segments_planned": {"value": names, "collected": True},
        "record_transport_segments_tested": {"value": tested, "collected": True},
        "record_transport_unprotected": {"value": unprotected, "collected": True},
        "record_transport_wrong_peer_accepted": {"value": wrong, "collected": True},
        "record_transport_unreachable": {"value": unknown, "collected": True},
        "record_transport_sender_verified": {"value": False, "collected": True},
        "record_transport_scope": {"value": "synthetic-record-lab-receivers", "collected": True},
        "record_transport_runtime_path_verified": {"value": False, "collected": True}}
    detail = ("송신자 인증서로 시험 기록 한 줄의 전달·확인과 인증서 없는 송신자 거부를 대조했다."
              if lab_senders else "핸드셰이크 대조만 수행했다. 승인 기록의 실제 전달은 확인하지 않았다.")
    # Same trial plan on both sides of an update: everything but each run's receiver address
    # (lab Pods get new IPs per release). Outcomes never enter the hash.
    plan = sha256_hex(canonical_json({"profile": PROFILE, "timeout": timeout,
        "required": sorted(values["record_tls_required_segments"]),
        "segments": [{k: v for k, v in row.items() if k != "host"} for row in segments]}))
    comparability = {"fixture_sha256": plan, "config_sha256": plan, "model_inventory_sha256": env.model.inventory_sha256,
                     "gpu": env.runtime.gpu_model, "driver": env.runtime.driver, "cpu": env.runtime.cpu}
    return EvidenceDraft(
        comparability={} if diagnostics else comparability,
        status=ExecStatus.ABORTED if diagnostics else ExecStatus.COMPLETED,
        data_origin=DataOrigin.EXAMPLE if env.data_origin == DataOrigin.EXAMPLE else DataOrigin.DECLARED,
        normal_control={"attempted": bool(rows), "succeeded": normal, "detail": detail},
        challenges=[{"step": step, "attempted": bool(rows)} for step in check.challenge_steps],
        observations=observations, config={"profile": PROFILE, "segments_sha256": sha256_hex(canonical_json(segments)),
                                           "lab_sender_verified": lab_sender_verified},
        started_at=started, finished_at=utcnow(), abort_reason="; ".join(sorted(set(diagnostics))) or None)
