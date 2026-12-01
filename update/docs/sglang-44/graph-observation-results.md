# REQ-20 native graph 호출·객체 관측 후보

2026-12-01. 기존 첫 기동 capture 로그 보고에 full-backend native capture_one·can_run·replay와 graph/output 객체 대응을 추가했다. 두 판본의 제품 update·판정·반출/복원까지 EXAMPLE로 검증했다. 실제 CPU 엔진·GPU 실행은 0건이다. REQ-20 전체나 88개 첫 GPU 준비 완료를 뜻하지 않는다.

## 관측과 준비

공식 두 태그의 FullCudaGraphBackend·ShapeKey·ForwardBatch 3개 소스를 고정했다. 감싼 FullCudaGraphBackend 세 함수는 양쪽 AST가 같다. 별도로 검토한 DecodeCudaGraphRunner의 capture/capture_one_shape는 판본 차이가 있어 이번에 감싸지 않았다. 정확 source/code 검증 뒤 native 호출·인수·반환·예외를 보존한다.

literal ShapeKey의 size/stream_idx와 variant의 process별 HMAC, ForwardBatch의 literal batch_size, 정확 dict인 native _graphs/_outputs에서 해당 shape의 graph/output 객체 HMAC을 남긴다. _output_buffer 참조·reuse bool과 replay 반환 객체가 native output map의 객체인지도 기록한다. size는 native shape 값이며 mode에 따라 token/request 단위가 달라질 수 있다. 이를 batch 수로 바꾸지 않는다.

맵 선택은 128개로 제한하고 실제 engine key의 hash/eq나 property를 실행하지 않는다. __dict__가 property로 가려져도 builtin descriptor만 사용한다. tensor·출력·원 index·GPU API를 읽거나 호출하지 않는다. 프로세스별 소금값과 fork 구분을 사용하며 다른 PID의 객체 HMAC을 합치지 않는다. 중첩 부모를 닫힌 context와 구분하고 원 예외를 그대로 전파한다. 각 세션의 2048행/2MiB 상한을 유지한다.

새 combined-session의 --include-cuda-graph로 독립 sink/seal을 조립한다. combined receipt /10, graph profile/wire /1이다. graph는 별도 private key를 추가하지 않으며 전체 선택의 키 13개는 그대로다. 기존 준비물은 수정하지 않고 새 라운드를 만든다. source-only인 봉인 자식은 source 자격만 확인하고 다른 관측은 계속한다. 기존 profiler/log 소비자의 /8·/9 인식 누락도 /10과 함께 연결했으며 unknown /11은 거부한다.

소유 수집은 전후 source/assets·현재 프로세스·namespace·boot/start·실행 파일·봉인을 검증한다. 엄격한 wire parser가 schema·hash chain·행 상한·source·operation 쌍/부모·원문 없는 metadata를 확인한다. native capture 반환 쌍이 현재 물리 recording과 결합되지 않으면 실행을 ABORTED로 남긴다. 수집한 불완전 projection과 이전 boot 로그는 artifact에 보존한다.

## 제품 경로와 미완료 범위

REQ-20 artifact의 native_graph_collection에 위 후보를 저장한다. helper 후보가 포함된 실제 수집은 최대 DECLARED, 대역은 EXAMPLE다. 실제 GPU capture/replay·입력 갱신·버퍼 수명·whole_scope_complete는 false이고 engine_sensor_violation은 미수집이다. 기존 native 생산자는 등록하거나 변경하지 않았다.

공통 reviewed dispatch는 adapter가 정한 정확 class/path descriptor를 사용하도록 확장했다. 기존 CheckDef·옵션·경로 형식·call receipt 검증은 유지하고 common core에는 엔진·판본 데이터를 넣지 않았다. prebound 실행에는 recipe/전이에서 이미 계산한 점검별 target pin을 사용한다. 정적 graph 소스 조회는 정확 태그 후보와 미자격 플래그만 반환하고, 실행 중 실제 설치 bytes 비교는 계속 수행한다.

검증한 paired scope는 REQ-20의 0.5.22→0.5.23이며, 두 이미지/프로세스 신원은 명시적 EXAMPLE 대역이다. 전체44의 모든 모드가 이 경계를 통과했다는 뜻이 아니다. 이 실행기는 native 기록 수집을 보강했으며 별도 기능 replay 자극·새 입력의 올바른 결과·실제 runner/request 귀속·GPU 완료·출력 복사/버퍼 수명은 남아 있다. normal_control은 이를 성공으로 바꾸지 않는다.

## 검증 원본

- r30 direct 11통과/4실패(2.34초/부모3.0125088초). 새 graph helper를 대역의 허용 목록에 반영하지 않은 오류였다. 수정 후7통과/1실패(3.03초/3.7278976초). 남은 실패는 새 시험이 update 전용 모드를 audit 경로로 실행한 것이어서 정식 paired update 시험으로 바꿨다. scope gate는 유지했다.
- paired 최초1실패(5.62초/7.0262523초): 정적 provider graph source 연결 누락으로 양쪽 NOT_RUN/RUN_BINDING_REQ20_NORMAL_TARGET_UNAVAILABLE. adapter에 정확 태그 후보 조회를 추가한 r31에서1통과(7.88초/8.9650809초).
- r32 shadow __dict__ 미실행 보강 뒤 직접·privacy·bootstrap·파서·paired CLI·hash/process/source/미수집 음성21통과(10.24초/11.6167418초).
- r33 정확 reviewed class/path·위조 descriptor 거부·reviewed paired CLI8통과(8.32초/9.4374501초). 양쪽 EVD COMPLETED/EXAMPLE, RPT official=false, FAIL 태그 CONDITIONS_UNMET/INSUFFICIENT_EVIDENCE. 실제 보안 위반 확인을 뜻하지 않는다. verify/export/restore/동일시각 재판정·원 Ref를 확인했다.
- 기존 reviewed dispatch·combined bootstrap/소비자·engine-neutral·INV-10 및 /8·/9 호환 영향91통과(19.84초/21.1193466초). 전체 suite나 CPU 엔진 실증은 아니다. 단계별 결과는 합산/이월하지 않는다.

현재 r33 source manifest 273cd1670231a7ac45747f67f1136cdb002b801a4aca65755f8e7d1f2de54025/751파일의 정확 delta·fresh verifier를 통과했다. r32 전체 source zip과 r33 delta zip에서 751파일 해시를 모두 재구성 확인했다. 고정 등록 관측기4개·팩·models/judges·engine profiles는 그대로다.

작업 폴더 밖 output/sglang24-graph-*에 태그 AST 검토·실패/통과 log/XML·wire/capture·store/report·bundle/복원·정확 Ref·도구 SHA 검토를 보존했다. Ref 원본은 sglang24-graph-product-result-refs-20261201.json이다. r30~r33 source manifest/delta와 source snapshot zip도 output에 있다. AWS 비용/크레딧 승인 대기·유료 자원 미생성 조건을 유지한다. 다음은 나머지 제한 경로의 핵심 관측과 전체44 입력/실행 경계를 계속 연결한다.
