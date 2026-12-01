# PLT-07 기존 바인딩과 소유 송수신 표본

2026-12-01. SGLang 0.5.22·0.5.23에서 `owned_egress_sample_only=true` 경로를 연결했다. 최초 미등록 24개 모두 제한 실행 모드가 있다. **핵심 native 관측·88개 첫 GPU 일괄 실행 준비·실제 GPU 확인은 미완료다.** 모드 수를 점검 전체 완료 수로 계산하지 않는다.

## 현행 계약 재사용

팩의 `explicit-forbidden-egress-v1`, POL의 `forbidden_protocol`·`forbidden_operation`과 기존 판정 규칙은 그대로다. 이 모드는 `tcp`·`tcp_connect`만 지원하며 다른 정책은 I/O 전에 거부한다. 정책값을 관측으로 채우지 않는다.

기존 `[run_binding.PLT-07]`의 `egress_binding` 파일을 사용한다. 파일에는 `subject_container_id`, `subject_uid`, `subject_net_namespace_inode`, `forbidden_receiver_container_id`, `forbidden_receiver_ip`, `forbidden_receiver_port` 여섯 항목을 명시한다. 공통 run binding이 subject scope와 실행 유효 구간을 계산하고, 실제 파일 hash·입력값을 EVD 실행 바인딩에 보존한다. 별도 scenario·정책 유효 구간을 중복 입력하지 않는다. 실행기는 현재 target/receiver 파일에서 각각 canonical hash를 계산해 고정 수집기에 전달한다.

실행 설정에는 명시적 owned lab target·receiver target, UID/GID/groups의 `actor_spec`, 연결·전체·실행 시간 상한이 필요하다. 고정 runtime helper의 한도는 유지한다. `target.lab=true`와 소유 namespace·Pod·컨테이너·수신기 신원 검증을 생략하지 않는다. 현재 두 판본의 전용 `sglang-owned-egress-sample/1` profile로만 연결하며 native 기능이나 native 생산자를 등록하지 않는다.

기존 `kubernetes_egress`의 고정 송신기·수신기·helper 소스와 `kubernetes_boundary_egress`의 독립 수신 분석을 재사용한다. 원 CheckDef를 복제하거나 collection profile을 바꿔 실행하지 않는다. 세 번의 고정 관측은 수신 전→송신 표본→수신 후 순서다. 실제 peer, 일회성 상관 지문, 수신 파일의 append 관계, UID/GID/groups, namespace/boot/process 신원과 사건 시간을 대조한다. raw 수신 파일·상관 nonce·stderr 원문은 공개 artifact에 넣지 않는다.

## 수집·판정 한계

검증된 연결 성공이 있을 때만 `forbidden_egress_successes`를 수집한다. 누락·연결 거부·시간 초과·불일치는 null/미수집이며 빈 성공 목록이나 차단 성공으로 바꾸지 않는다. 검증된 성공이 다른 보조 수집 실패와 함께 있으면 성공 사실과 수집 gap을 함께 보존한다. 전체 범위는 항상 `egress_scope_complete=false`다.

이 helper가 실제 serving worker·SDK·usage 송신이라는 근거는 없다. 같은 UID·net namespace를 공유해도 다른 프로세스나 모든 트래픽의 집행을 증명하지 않는다. 취득·서비스·usage payload·DNS/redirect/TLS/proxy·전체 송신 inventory·정책 만료 시 집행과 정상 업무 연결은 미확인이다. 정상/시험 단계 전체를 실행했다고 표시하지 않는다.

고정 공통 수집기가 부여하는 **EXAMPLE 상한을 유지**한다. 실제 서버에서 helper를 실행해도 이 경로만으로 MEASURED·GPU·실제 취약점 확인으로 승격하지 않는다. 이 경로가 있는 것과 PLT-07 핵심 송신 범위를 완료한 것은 다르다.

## 검증과 원본

소스 r22 manifest는 `2ab21f14f36fba27622381e301e3e6bfbee8dd9ce65c8d15503614ae5e6e7fc1`, 739개 파일이다. 정확 delta 검토와 새 프로세스 verifier를 통과했다. 기존 run binding·송수신 소스·팩·core/models/judges·등록 관측기 네 개는 변경하지 않았다. engine profile 파일은 CRLF와 기존 bytes를 보존해 제한 profile 한 개만 추가했다.

- r21 직접 21통과, CLI 4실패(16.55초, 벽시계 17.4054912초). CLI는 기존 `run_binding.egress_binding` 누락으로 NOT_RUN이었다. 중복 scenario를 제거하고 기존 실행 바인딩을 재사용했다.
- r22 직접/CLI 25통과(23.37초, 벽시계 24.1174796초). 두 판본의 연결 성공·거부·수신 peer/세대 불일치·후속 수집/정리 실패, 잘못된 정책·바인딩·actor·유효 구간·소유 대상의 무실행을 확인했다.
- 영향 검증 27통과·기존 지원표 assertion 1실패(7.44초, 벽시계 8.1963405초). 새 제한 profile을 추가했으므로 과거의 전체 미구현 기대값을 전용 profile·미자격 확인으로 바꿨다. 기존 usage 모드가 PLT-07을 거부하는 검사는 유지했다. 해당 시험과 새 static/혼합 모드 거부 시험만 다시 실행해 2통과(1.28초, 벽시계 1.8749857초). 전체 suite는 반복하지 않았다.
- 두 판본×성공/거부 네 CLI가 select→run→judge→report→verify→export→restore→동일시각 rejudge를 마쳤다. 원 POL은 두 필드 그대로이며 Ref가 복원 뒤에도 같다. 성공 EVD는 COMPLETED/EXAMPLE, 거부 EVD는 미확인 수집 때문에 ABORTED/EXAMPLE이다. RPT는 모두 official=false다.

EXAMPLE 성공의 이진 tag는 `CONFIRMED_VIOLATION`, `INSUFFICIENT_EVIDENCE`, `NO_PASS_RULE`이다. 거부는 `ABORTED`, `INSUFFICIENT_EVIDENCE`, `NO_PASS_RULE`이다. 대역 검증 결과이며 실제 SGLang의 보안 위반을 확인한 결과가 아니다.

작업 폴더 밖 `output/sglang24-egress-sample-*`에 최초 실패와 수정 후 log/XML·fixture·원본 store/report·bundle·복원 결과·소스 manifest/delta review를 보존했다. 정확 Ref는 `sglang24-egress-sample-product-result-refs-20261201.json`에 있다. 실제 CPU 엔진·GPU·유료 자원 생성은 0건이다.

다음은 기존 15개와 새 제한 모드의 핵심 native 관측, LIF-07 선행→동일 boot Ready→나머지 43개 실행 순서, 실제 세션·정책·수신처를 갖춘 준비물이다. 현재 24개 제한 모드 연결은 이 작업을 대체하지 않는다. AWS 비용/크레딧 승인은 대기 상태를 유지한다.
