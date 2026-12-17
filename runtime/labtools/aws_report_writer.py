"""Write local JSON and human-readable acceptance results."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Mapping

from .aws_evidence import FIXED_REQUESTS, fixed_request_hash, RESULTS, utc_now, overall_result, redact_secrets
from .aws_reports import (
    report_value,
    report_probe_value,
    report_binary_path,
    report_summary,
    REPORT_CASES,
    report_reason,
    publish_report,
)


class ReportWriter:
    def write_report(self) -> tuple[Path, Path]:
        report = {
            "schema": "runtime-aws-acceptance/1.0",
            "run_id": self.evidence_dir.name,
            "started_at": self.run_started_at,
            "ended_at": utc_now(),
            "kube_context": self.context,
            "namespace": self.namespace,
            "engine": self.engine,
            "fixed_request_sha256": fixed_request_hash(),
            "fixed_requests": [
                {
                    "route": route,
                    "max_tokens": payload["max_tokens"],
                    "payload_sha256": hashlib.sha256(
                        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
                    ).hexdigest(),
                }
                for route, payload in FIXED_REQUESTS
            ],
            "engine_pod_configuration": self._pod_configuration(),
            "gateway_url": self.gateway,
            "port_forward": {
                "recovery": "tool_owned_kubectl_port_forward"
                if self.reconnect_at
                else "external_url_untouched"
                if not self.gateway_loopback
                else "none_opened",
                "reconnect_at": self.reconnect_at,
                "after_exit": "tool_owned_forward_closed; user_forward_must_be_restarted_if_its_pod_died"
                if self.gateway_loopback
                else "unchanged",
            },
            "observation_dir": str(self.observation_dir),
            "requested_cases": list(self.args.cases),
            "allow_collector_stop": self.args.allow_collector_stop,
            "allow_engine_restart": self.args.allow_engine_restart,
            "allow_compare_policy": getattr(self.args, "allow_compare_policy", False),
            "allow_bundle_switch": getattr(self.args, "allow_bundle_switch", False),
            "allow_gateway_restart": getattr(self.args, "allow_gateway_restart", False),
            "overall": overall_result(self.cases),
            "result_counts": {
                result: sum(case["result"] == result for case in self.cases) for result in sorted(RESULTS)
            },
            "decision_notes": [
                (
                    "AWS-04 and AWS-05 accept only connect_ex timeout errnos as a block candidate, "
                    "and require the exact Hubble flow to be dropped plus their allowed-path "
                    "controls. ECONNREFUSED and other failures remain unknown."
                ),
                (
                    "AWS-07 clean stop is decided by stopped heartbeats, Gateway collector "
                    "unavailability, a 200 request with target marked unverified after the stale window, "
                    "collector and target recovery, and recovered inference. Gap records are supplementary."
                ),
                "AWS-13 compares bundle file bytes to SHA-256 in bundle.json; this is not a signature or approval verification.",
            ],
            "known_gaps": [
                "The first AWS run must confirm that this Cilium configuration manifests a blocked connect as EAGAIN/EWOULDBLOCK/ETIMEDOUT; another errno is not accepted as policy-block evidence.",
                "AWS-06 accepts only EROFS as read-only mount evidence. EPERM may be Tetragon enforcement and EACCES may come from ownership/mode before a read-only mount is tested.",
            ],
            "cases": self.cases,
        }
        token_values = (*self.tokens.values(), self.wrong_token)
        secrets = (
            *token_values,
            *(hashlib.sha256(token.encode("utf-8")).hexdigest() for token in token_values),
        )
        safe_report = redact_secrets(report, secrets)
        encoded = json.dumps(safe_report, ensure_ascii=False, indent=2) + "\n"
        if any(secret and secret in encoded for secret in secrets):
            raise RuntimeError("secret redaction failed")
        json_path = self.evidence_dir / "report.json"
        json_path.write_text(encoded, encoding="utf-8")
        os.chmod(json_path, 0o600)
        lines = [
            "# AWS 런타임 인수 시험 보고서",
            "",
            "이 보고서는 해당 환경에서 한 번 실행한 결과다. 통과가 기능 완성을 뜻하지 않는다.",
            f"- 실행: `{safe_report['run_id']}`",
            f"- 환경/네임스페이스: `{self.context}` / `{self.namespace}`",
            f"- 전체 결과: **{safe_report['overall']}**",
            "",
            "## 시험 결과",
            "",
            "| 시험 | 결과 | RT | 확인한 값 | 판정 이유 |",
            "| --- | --- | --- | --- | --- |",
        ]
        for case in safe_report["cases"]:
            reason = report_reason(case).replace("|", "\\|")
            summary = report_summary(case).replace("|", "\\|")
            lines.append(
                f"| {case['case_id']} {case['title']} | {case['result']} | "
                f"{', '.join(case['rt_ids'])} | {summary} | {reason} |"
            )
        lines.extend(
            [
                "",
                "상세 명령, HTTP 상태, 요청 ID, 사용한 record 필드와 관측 참조는 `report.json`에 있다.",
                "응답 본문, prompt, token 및 token hash는 보고서에 저장하지 않는다.",
                "AWS-13 무결성 검사는 SHA-256 바이트 대조이며 서명 검증이 아니다.",
                "관측 화면 확인은 사람이 수행한다. 도구 결과만으로 화면 표시를 통과 처리하지 않는다.",
                "",
                "## 판정 기준",
                "",
                *[f"- {case['case_id']}: {REPORT_CASES[case['case_id']].criteria}" for case in safe_report["cases"]],
                "",
                "## 아는 한계",
                "",
                *[f"- {case['case_id']}: {REPORT_CASES[case['case_id']].gap}" for case in safe_report["cases"]],
                "",
            ]
        )
        for case in safe_report["cases"]:
            if case["case_id"] != "AWS-11":
                continue
            evidence = case.get("evidence") or {}
            warnings = evidence.get("false_warnings")
            lines.extend(["## AWS-11 잘못된 경고 목록", ""])
            phase_evidence = evidence.get("phase_evidence")
            if isinstance(phase_evidence, Mapping):
                lines.extend(
                    [
                        f"단계 근거: 유효 실행 {report_probe_value(phase_evidence.get('valid_exec_count'))}건, "
                        f"미확인 실행 {report_probe_value(phase_evidence.get('unknown_exec_count'))}건, "
                        f"신선도 {report_value(phase_evidence.get('freshness'), allowed={'fresh', 'legacy_unbounded', 'unconfirmed'})}, "
                        f"출처 {', '.join(report_value(item, allowed={'declared', 'engine_signal', 'test_controller'}) for item in phase_evidence.get('bases', [])) or '확인 못 함'}, "
                        f"시간표 쓰기 시각 {report_probe_value(phase_evidence.get('timeline_written_at', [None])[-1] if phase_evidence.get('timeline_written_at') else None)}",
                        "",
                    ]
                )
            if evidence.get("warning_list_complete") is not True:
                lines.extend(
                    [
                        "관측 조회 실패·수집 공백·수집기 불가 또는 최근 50행 제한으로 전체 목록·건수 확인 못 함. 아래는 조회된 일부다.",
                        "",
                    ]
                )
            if not isinstance(warnings, list):
                lines.append("관측 목록 확인 못 함")
            elif not warnings:
                lines.append("관측된 잘못된 경고 0건 (단계 근거와 목록 완전성은 별도 판정)")
            else:
                for item in warnings:
                    if not isinstance(item, Mapping):
                        continue
                    lines.append(
                        f"- {report_probe_value(item.get('observed_at'))} · "
                        f"{report_binary_path(item.get('binary'))} · "
                        f"{report_value(item.get('exec_verdict'), allowed={'outside_allowlist', 'phase_signal_unverified', 'exec_from_cache'})}"
                    )
            lines.extend(
                ["", "응답 시간은 참고값이며 판정에 쓰지 않는다. 탐지 시간은 기준 없이 판정에 쓰지 않는다.", ""]
            )
        markdown = "\n".join(lines)
        if any(secret and secret in markdown for secret in secrets):
            raise RuntimeError("secret redaction failed")
        md_path = self.evidence_dir / "report.md"
        md_path.write_text(markdown, encoding="utf-8")
        os.chmod(md_path, 0o600)
        public_dir = getattr(self.args, "public_report_dir", None)
        if public_dir is not None:
            publish_report(safe_report, Path(public_dir), secrets)
        return json_path, md_path
