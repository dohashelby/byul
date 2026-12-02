# 시험·점검 도구

저장소 체크아웃과 노드의 `/opt/byul/runtime/labtools`에서 사용하는 도구입니다.
이 폴더는 wheel에 포함되지 않습니다. 운영용 도구는 `tools/`에 있습니다.

실행: `cd runtime && python -B labtools/<이름>.py …`
모듈 실행: `cd runtime && python -B -m labtools.<이름> …`

## 환경 S 블록 B 계측

`env_s_benchmark`는 실환경에서 운영자가 준비한 **vLLM** 배포 조건 한 가지를 한 번 측정한다. 같은 리전의 부하 생성기에서 실행한다. 10개 요청마다 티켓 요약 5건, 이력을 포함한 후속 질문 3건, 문서 요약 2건을 보낸다. `max_tokens`는 각각 128, 160, 256이며 실제 출력 토큰 수는 응답의 usage로 집계한다. 각 실행은 워밍업 10건, 일반 요청 N건(처리량), 스트리밍 요청 N건(첫 텍스트 토큰 지연) 순서다. 기본 N은 100이다.

`runtime/`에서 다음처럼 실행한다. 변수에는 배포에서 확인한 값을 넣는다. 각 파일명에 회차·배치·경로·플러그인 상태를 포함한다.

```bash
PYTHONPATH=src:. python -B -m labtools.env_s_benchmark run \
  --url "$GATEWAY_URL" --route byul --placement same-node --plugin off --block 1 \
  --campaign "$CAMPAIGN" --gateway-digest "$GATEWAY_DIGEST" --engine-digest "$ENGINE_DIGEST" \
  --model test-model --model-revision "$MODEL_REVISION" --context-length 2048 \
  --count 100 --concurrency 2 --token-env-file "$TOKEN_ENV_FILE" > "$RUN_JSON"
```

| 배치 조건 | 실행 전 확인 | 비교 지표 |
|---|---|---|
| `direct` / `tetragon` / `byul` | 앞의 두 경로는 엔진 경유, Tetragon 단독 조건에서는 관측을 켠다. BYUL 조건은 Gateway를 경유한다. Gateway 토큰 파일은 `byul`에서만 지정한다. | 동일 블록·배치·플러그인 조건에서 직접 경로 대비 p95 TTFT 증가율, 요청/초·출력 토큰/초 감소율 |
| `same-node` / `split` | Gateway와 엔진이 같은 워커인지, 별도 노드인지 확인한다. 엔진 포트는 승인된 통제 경로에서만 접근하며 두 배치의 요청 출발 위치·전송 구간을 맞춘다. | 같은 경로와 플러그인 상태에서 배치 변경에 따른 차이 |
| `off` / `on` | 공식 엔진 이미지 digest를 유지한다. 후보판에서 초기화 컨테이너를 통한 플러그인 전달과 엔진 적재를 확인하고 조건을 기록한다. | 같은 배치와 경로에서 플러그인 켬·끔의 처리량 차이 |

분리 배치에는 기존 Kubernetes 제어 노드와 별도로 CPU 통제 워커 `m6i.xlarge` 1대를 사용한다. 엔진 포트의 보안 그룹 출발지는 통제 노드로 한정한다. 블록 B는 지정받은 12/8 후보 커밋에서 Gateway를 다시 빌드하고, `serving-s`의 `serving-engine`에 초기화 컨테이너 패치를 적용한 뒤 측정한다. 1회차 `a03b4630` 빌드는 준비와 사전 확인에 사용한다. [목표 배치](../../docs/plan/09_테스트베드.md)

이름표는 운영자가 입력한 조건이다. 도구는 배치·정책을 전환하지 않는다. 결과에는 노드 배치, Tetragon 상태, 플러그인 적재 증거를 함께 보관한다. 직접 경로와 Tetragon 단독은 토큰 파일 없이 승인된 엔진 경로를 지정한다. 같은 비교에 쓰는 요청 수·모델 리비전·컨텍스트·이미지·부하 생성기·동시성은 고정한다. 1회차 기준 컨텍스트는 vLLM 2048, SGLang 2112다. 블록 B의 SGLang 범위는 기능과 F076이다.

블록 1~3마다 각 조건을 실행하고 `python -B -m labtools.env_s_benchmark compare RUN1.json RUN2.json …`로 비교한다. 비교 JSON에는 기준·비교 조건, 누락 조합, 짝별 변화율이 들어간다. 요청 오류가 있는 짝은 `request_errors`, 토큰 집계가 누락된 처리량은 `null`로 남긴다. `complete_matrix`는 36개 조합의 **수집 여부**다. 공식 판정에는 블록별 절대 수치와 오류 분모도 함께 사용한다. 12/9~10에 공정성·보호 비용 핵심 블록을 우선 측정한다.

보호 비용 결과표는 `python -B -m labtools.env_s_benchmark compare --format markdown RUN1.json RUN2.json …`으로 생성한다. 각 블록의 실제 성공 수·TTFT·처리량과 비교 조건별 변화율을 함께 표시한다.

### GPU 회수 표본

`PYTHONPATH=src:. python -B -m labtools.env_s_gpu_metrics --metrics-url "$METRICS_URL" --pod-uid "$POD_UID" --gateway-digest "$GATEWAY_DIGEST" --engine-digest "$ENGINE_DIGEST" --context-length 2048 > "$SAMPLES_JSON"`

단일 vLLM Pod에 고정한 `/metrics`에서 취소 전부터 후속 정상 요청까지 실행 중 요청 수와 KV 사용 비율(0~1)을 수집한다. 창을 열기 전후 Pod UID가 같은지 확인한다. 같은 측정 호스트 시계로 요청 시작·취소·후속 200 시각과 요청 ID를 기록해 표본의 시작·종료 시각과 대조한다. 엔진에서 관측된 지표 이름이 다르면 `--running-metric`, `--kv-metric`으로 실제 gauge 이름을 지정한다. 복수 시계열, 잘못된 타입, 지표 누락, 읽기 실패는 `null`과 오류로 남긴다.

| 회수 결과표 열 | 기록할 값 |
|---|---|
| 식별 | 회차, 엔진/Gateway digest, Pod UID, 컨텍스트 길이, 요청 ID |
| 요청 전 / 처리 중 | 유휴 실행 수·KV 기준값, 취소 전 실제 실행 수·KV 표본 |
| 취소 후 | 판정에 사용할 대기 시간, 실행 수 0과 KV 기준값 복귀를 관측한 시각 |
| 후속 요청 | 후속 HTTP 상태와 시각. 지표 또는 요청 증거가 누락되면 미확인 |
