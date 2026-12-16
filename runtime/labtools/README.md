# 시험·점검 도구

[고객 설치](../../docs/installation/README.md)에서는 이 디렉터리를 제외합니다. 실증 재현과 개발 시험을 위해 저장소 체크아웃과 노드의 `/opt/byul/runtime/labtools`에서 사용하는 도구입니다.
이 폴더는 wheel에 포함되지 않습니다. 운영용 도구는 `tools/`에 있습니다.

실행: `cd runtime && python -B labtools/<이름>.py …`
모듈 실행: `cd runtime && python -B -m labtools.<이름> …`
