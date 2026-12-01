# LIF-10 후보 실행기의 paired reviewed dispatch 연결

2026-12-01. 44개 일괄 실행 준비 점검 중 LIF-10의 SGLang 후보 모드가 기존 종료 관측 클래스·준비물 형식을 요구하는 reviewed gate와 맞지 않는 것을 확인했다. 후보 전용 정확 class·target/prepared 경로·true-only 옵션 descriptor와 기존 준비 receipt hash 검증을 연결했다. 공통 core에는 엔진/판본 데이터를 추가하지 않았다.

기존 3요소 descriptor는 유지한다. 추가 옵션은 비어 있지 않은 dict, 정규 _only 키와 정확 bool True로만 받는다. 실행기의 정확 module/class, CheckDef.executor, 설정 키 집합과 경로 형식 검사를 유지한다. LIF-10 target은 원 recipe의 고정 bytes와 봉인 ENV/소유 Pod binding에서 계산하며, 일반 lab:false 제약을 유지한다.

후보 prepared_recording은 주입된 adapter의 정확 세션 검증기와 준비물 해시를 확인한다. 실제 호출에서도 expected_prepared_sha256를 재검사하므로 preflight 이후 변경은 엔진/HTTP I/O 전에 거부한다. 원 client-close·native source/asset/process/wire 검사, 불완전 증거와 producer/GPU/full scope false는 유지한다.

## 결과와 원본

- r36 직접 10통과, paired 1실패(6.62초/부모7.281초). 실제 reviewed 호출의 expected_prepared_sha256 인수가 후보 실행기에 없던 연결 오류였다. 원 실패 EVD·entered/terminal·보고·로그를 보존하고 실행기 인수 수신과 재검사를 추가했다.
- r37 영향 직접2+paired1=3통과/8미선택(5.51초/6.094초). 범위는 LIF-10 하나의 0.5.22→0.5.23이고 전체44가 아니다. 두 EVD는 COMPLETED/EXAMPLE, RPT는 비공식이다. 준비물/target pin·정확 실행 메서드 진입, verify·반출/복원·동일 시각 재판정 Ref를 확인했다. 보안 태그 CONDITIONS_UNMET/INSUFFICIENT_EVIDENCE와 미수집 사실을 유지했다.
- 기존 reviewed dispatch·INV-10·엔진 중립·graph descriptor 영향 묶음은 38통과/2실패/9미선택(5.76초/6.328초). 실패 2개는 fixture 출력이 저장소 안에 있어 기존 LIFECYCLE_OUTPUT_IN_REPOSITORY 보호 규칙에 걸렸다. 저장소 밖의 새 임시 디렉터리에서 해당 2개만 다시 실행해 2통과/10미선택(1.76초/2.328초). 제품 보호 규칙을 바꾸지 않았다.
- r36 manifest `90143bad22362d4e177fe136bb2c8e96c63bec5f4f307a8e220152ff1463fa14`, 757파일/delta4. r37 `22d10aa06b902a3b9ea51deb204714dd6251c877f2bd761aec506fe5e6828361`, 757파일/delta1. 검토 receipt와 fresh verifier, 정확 delta archive를 보존했다. r32 전체부터 r37까지 archive로 757파일 hash 재구성을 확인했다.
- output/sglang24-reviewed-request-* 및 reviewed-dispatch-affected/native-affected 로그가 원본이다. 후속 pytest가 임시 디렉터리를 정리하기 전에 paired 원본 archive를 보존했고 PLAN1/EVD2/RES2/RPT1 Ref는 이 archive의 복사본에서 확인했다. 실제 엔진 CPU/GPU0건, 나머지 핵심 관측과 전체88 준비는 미완료이며 AWS 비용 승인은 여전히 대기 중이다.
