# 고객 아카이브 재현

`0fc1ae73373f47300bfbd5849e24094693f71a6e`의 깨끗한 체크아웃, 검증된 고객 템플릿 `candidate-134676c7`, 촬영 후보의 Gateway tar와 웹 dist 및 이미지에 내장된 runtime wheel을 사용한다. 이 디렉터리는 레시피를 보관하는 곳이다. `--source`에는 레시피 브랜치와 분리된 원 후보 체크아웃을 지정한다.

```sh
python3 -B assemble_customer.py \
  --source "$SOURCE_0FC1" --template "$VERIFIED_TEMPLATE" \
  --image "$GATEWAY_TAR" --wheel "$GATEWAY_WHEEL" --web-dist "$WEB_DIST" \
  --output "$NEW_OUTPUT_PARENT/verified-customer-release" \
  --archive "$NEW_OUTPUT_PARENT/byul-customer-0fc1ae73-verified.tar.gz"
```

`build-inputs.json`이 소스 커밋, 템플릿의 파일별 체크섬 목록, 이미지와 wheel 해시, 웹 dist 26개 파일 및 최종 아카이브의 해시를 고정한다. 조립기는 템플릿의 파일과 체크섬을 먼저 대조한다. 출력 경로는 기존 파일이 없는 곳을 사용한다.

템플릿에 없는 플랫폼 실측 API 모듈 세 개와 읽기 전용 런타임 보고서 계약을 원 후보에서 가져온다. `byul_platform.demo`는 개발용 EXAMPLE 자료를 생성하므로 제외한다. 읽기 전용 보고서 계약의 포함을 위해 Lab 실행기·시험 데이터 제외를 해제하지 않는다.

재현 결과의 SHA-256은 `e1853a3d7c682ea8ba1cadbef499606f65a47101d010f33978fd6b0e973c0aaa`다. 다른 해시가 나오면 조립기는 아카이브를 출력 경로에 게시하지 않는다. 기존 검증 아카이브는 보존한다.
