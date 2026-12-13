# Tetragon 정책 상태를 포함한 고객 패키지 재현

각 고객 아카이브에 동봉된 `build-inputs.json`은 Git 커밋, 입력 아카이브의
SHA-256, 빌드한 웹 파일 목록과 해시, 최종 아카이브의 이름과 해시를 고정한다.
기존 0fc1ae73 패키지를 검증용 템플릿으로 쓴다. 기존 파일 목록·해시를
`package.py`에서 다시 검증한다. Gateway 설정은 기존 이미지가 이미
지원하는 상태 파일 경로를 사용한다. 기존 linux/amd64 이미지와 wheel은
템플릿에서 꺼내고, 패키지 도구가 이미지에 내장된 wheel까지 대조한다.
플랫폼의 읽기 전용 LAB 보고서 응답 검증에 필요한
`contracts/schemas/runtime-lab-report.schema.json`을 Git 소스에서 포함한다.

1. 작업용 임시 디렉터리에서 입력 아카이브 SHA-256과 잠금 파일을 대조한 후
   아카이브를 새 디렉터리에 푼다. `TEMPLATE`은 그 안의 최상위 릴리스 폴더다.
2. 잠금 파일의 커밋을 `git archive`로 빈 `SOURCE`에 푼다. 잠금 파일에
   기록된 Node/npm으로 `platform/web`에서 `npm ci`, `npm run build`를
   실행한다. 생성한 `dist`의 파일 목록과 SHA-256을 잠금 파일에 대조한다.
3. Python 3.12에서 아래 명령을 실행한다. `PACKAGE_DIR`의 마지막 경로
   요소는 잠금 파일의 `package_directory`와 같아야 한다.

```sh
python3.12 "$SOURCE/runtime/deploy/gateway/customer/package.py" \
  --source "$SOURCE" --template "$TEMPLATE" \
  --wheel "$TEMPLATE/wheels/serving_runtime-0.0.0.dev0-py3-none-any.whl" \
  --image "$TEMPLATE/images/gateway-linux-amd64.tar" \
  --web-dist "$SOURCE/platform/web/dist" \
  --output "$PACKAGE_DIR" --archive "$ARCHIVE"
```

4. 생성한 파일을 `(cd "$PACKAGE_DIR" && sha256sum -c SHA256SUMS)`로
   검증한다. 최종 아카이브 SHA-256도 잠금 파일과 일치해야 한다.
5. 고객 설치 문서의 수집기와 설치 점검 절차를 적용한다. 출고 환경의 실제
   센서·토큰·대상 Pod를 사용한 시험 결과는 패키지 생성 및 파일 검증 결과와
   함께 기록한다.
