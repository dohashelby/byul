# Gateway 이미지 취약점 원장

## 2026-12-17 계정 관리 패키지 갱신 및 도구 사용 경로 확인

[Gateway 스캔 원본](https://github.com/dohashelby/byul/actions/runs/49994451451/job/154105635304)에서 추가로 확인한 HIGH 4건 중 두 건은 같은 shadow 소스 패키지에서 나왔다. 최종 이미지에서 `login.defs`와 `passwd`를 갱신하고 두 패키지의 최소 수정 버전을 각각 검사한다.

아래 SQLite와 dpkg 항목은 trixie에서 미해결이다. 최종 이미지에서 `sqlite3` 셸, `dpkg-source` 또는 quilt 처리 모듈이 발견되면 빌드를 중단한다. Python의 SQLite 연결은 별도로 확인한다. 이 검토는 해당 도구가 없는 Gateway 이미지에만 적용하며, 도구를 추가할 경우 사용 경로를 다시 검토한다.

## 2026-12-11 libc 수정

`CVE-2026-136270`의 Debian trixie 보안 저장소 수정판은 `2.41-12+deb13u6`이다. [Debian 보안 추적기](https://security-tracker.debian.org/tracker/CVE-2026-136270)는 기존 `2.41-12+deb13u5`를 취약, 수정판을 해결로 표시한다. 확인 당시 공식 `python:3.12-slim`의 [이미지 인덱스](https://hub.docker.com/layers/library/python/3.12-slim/images/sha256-e135dd05bcfc574a593c68183a77e58b24bd3753c81262a644603e52a3134a30)는 기존 `sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` 그대로였다. 따라서 Gateway 최종 스테이지에서 `libc6`·`libc-bin`을 보안 저장소에서 갱신하고 두 패키지 모두 수정판 이상인지 빌드 중 검사한다. 예외 승인 대상이 아니며 새 이미지의 스캔 통과가 최종 확인이다.

기준은 `ce751836` linux/amd64 Gateway의 [Trivy 원본](https://github.com/dohashelby/byul/actions/runs/47285407832)이다. HIGH 54건은 모두 Debian 13 베이스 OS에서 나왔다. Python 의존성 검출은 0건이다. 수정 판본은 Debian trixie 배포판 기준이다.

| CVE | 베이스 OS 바이너리 | 기존 판본 | trixie 수정 판본 | Gateway 사용 경로 |
| --- | --- | --- | --- | --- |
| [CVE-2026-150246](https://security-tracker.debian.org/tracker/CVE-2026-150246) | login.defs, passwd | 1:4.17.4-2 | 1:4.17.5-0+deb13u1 | 보안 수정판 설치 후 빌드 단계에서 Gateway 전용 그룹과 계정을 생성한다. |
| [CVE-2026-119586](https://security-tracker.debian.org/tracker/CVE-2026-119586) | libsqlite3-0 | 3.46.1-7+deb13u2 | 없음 · Debian no-dsa | Python SQLite API를 사용한다. CLI의 .recover 출력을 셸에 다시 입력하는 경로가 없다. |
| [CVE-2026-91094](https://security-tracker.debian.org/tracker/CVE-2026-91094) | dpkg | 1.22.22 | 없음 · Debian no-dsa | 빌드 중 Debian 바이너리 패키지를 설치한다. Gateway는 quilt 형식의 Debian 소스 패키지를 풀지 않는다. |
| [CVE-2025-69720](https://security-tracker.debian.org/tracker/CVE-2025-69720) | ncurses-base, ncurses-bin, libncursesw6, libtinfo6 | 6.5+20250216-2 | 없음 | HTTP 서비스와 조회에서 터미널·curses 기능을 호출하지 않는다. |
| [CVE-2026-107494](https://security-tracker.debian.org/tracker/CVE-2026-107494) | libssl3t64, openssl, openssl-provider-legacy | 3.5.9-1~deb13u1 | 3.5.10-1~deb13u1 | Python ssl로 TLS 수신·HTTPS 전달을 수행한다. 영향을 받는 QUIC은 Gateway의 TCP TLS 경로에서 쓰지 않는다. |
| [CVE-2026-119373](https://security-tracker.debian.org/tracker/CVE-2026-119373) | libsqlite3-0 | 3.46.1-7+deb13u2 | 없음 | Gateway의 저장·조회는 레코드 저널을 사용한다. FTS5 호출이 없다. |
| [CVE-2026-119374](https://security-tracker.debian.org/tracker/CVE-2026-119374) | libsqlite3-0 | 3.46.1-7+deb13u2 | 없음 | 요청과 사고 조회에서 SQLite DB나 FTS5 인덱스를 열지 않는다. |
| [CVE-2026-119379](https://security-tracker.debian.org/tracker/CVE-2026-119379) | libsqlite3-0 | 3.46.1-7+deb13u2 | 없음 | Gateway에서 SQLite session changeset 입력·적용 경로를 확인하지 못했다. |
| [CVE-2026-124709](https://security-tracker.debian.org/tracker/CVE-2026-124709) | libssl3t64, openssl, openssl-provider-legacy | 3.5.9-1~deb13u1 | 3.5.10-1~deb13u1 | Python ssl은 TCP TLS에 쓰며 QUIC 스트림은 사용하지 않는다. |
| [CVE-2026-124851](https://security-tracker.debian.org/tracker/CVE-2026-124851) | libzstd1 | 1.5.7+dfsg-1 | 1.5.7+dfsg-1+deb13u1 | OS 간접 의존성이다. 요청과 관측 경로에서 Zstandard 압축 해제 호출을 확인하지 못했다. |
| [CVE-2026-16742](https://security-tracker.debian.org/tracker/CVE-2026-16742) | libsystemd0, libudev1 | 257.13-1~deb13u1 | 없음 | 비특권 Python 서비스가 systemd-homed 홈 레코드를 처리하는 경로를 확인하지 못했다. |
| [CVE-2026-54369](https://security-tracker.debian.org/tracker/CVE-2026-54369) | libacl1 | 2.3.2-2+b1 | 없음 | Gateway는 기록 파일 모드와 소유권을 확인한다. ACL 변경 API 또는 setfacl 호출을 확인하지 못했다. |
| [CVE-2026-76642](https://security-tracker.debian.org/tracker/CVE-2026-76642) | bsdutils, libblkid1, liblastlog2-2, libmount1, libsmartcols1, libuuid1, login, mount, util-linux | 아래 ¹ | 없음 · 차기 포인트 릴리스 예정 | 이미 연결된 볼륨을 사용한다. mount 외부 헬퍼나 X-mount 훅을 호출하지 않는다. |
| [CVE-2026-78408](https://security-tracker.debian.org/tracker/CVE-2026-78408) | bsdutils, libblkid1, liblastlog2-2, libmount1, libsmartcols1, libuuid1, login, mount, util-linux | 아래 ¹ | 없음 · 차기 포인트 릴리스 예정 | 요청 처리와 관측에 nsenter 또는 cgroup 이동 호출이 없다. |
| [CVE-2026-78409](https://security-tracker.debian.org/tracker/CVE-2026-78409) | bsdutils, libblkid1, liblastlog2-2, libmount1, libsmartcols1, libuuid1, login, mount, util-linux | 아래 ¹ | 없음 · 차기 포인트 릴리스 예정 | 볼륨 연결은 배포 계층이 수행한다. Gateway는 X-mount.subdir 또는 mount tree를 다루지 않는다. |
| [CVE-2026-78410](https://security-tracker.debian.org/tracker/CVE-2026-78410) | bsdutils, libblkid1, liblastlog2-2, libmount1, libsmartcols1, libuuid1, login, mount, util-linux | 아래 ¹ | 없음 · 차기 포인트 릴리스 예정 | Gateway의 기록 읽기·쓰기에서 bind mount나 X-mount 소유권·모드를 설정하지 않는다. |
| [CVE-2026-9538](https://security-tracker.debian.org/tracker/CVE-2026-9538) | perl-base | 5.40.1-6+deb13u1 | 없음 · Debian postponed | Gateway에서 Perl을 호출하지 않는다. 별도 에이전트의 자료 반출은 Python tarfile로 처리한다. |

¹ `2.41.5-0+deb13u1`의 `libblkid1`, `liblastlog2-2`, `libmount1`, `libsmartcols1`, `libuuid1`, `mount`, `util-linux`와 `bsdutils`(`1:2.41.5-0+deb13u1`), `login`(`1:4.16.0-2+really2.41.5-0+deb13u1`)이다.

Gateway 이미지에서 `mount` 바이너리 패키지만 제거했다. 같은 Trivy DB에서 이 패키지의 4건이 사라져 HIGH 47→43, 고유 CVE 11개 유지, 신규 0건이다. `ncurses-base`, `ncurses-bin`, `perl-base`, `util-linux`, `bsdutils`는 Debian 필수 패키지이며 `login`은 보호 패키지다. `libncursesw6`는 Python의 curses 확장 모듈을 보존하기 위해 유지했다. `libtinfo6` 및 나머지 util-linux 라이브러리는 의존성 때문에 유지했다.

trixie에서 미해결인 항목도 Debian forky/sid에는 수정 판본이 있다. `ncurses 6.6+20251231-1`(69720), `sqlite3 3.54.1-1`(119373·119374·119379), `systemd 261.2-1`(16742), `acl 2.4.0-1`(54369), `util-linux 2.42.3-1`(76642·78409·78410)과 `2.42.4-1`(78408), `perl 5.42.3-1`(9538)이다. Gateway의 trixie 베이스에는 해당 릴리스 패키지를 섞지 않는다.

범위는 제품 Gateway의 `serve` 진입점, HTTP/TLS, 전달, 기록 및 사고 조회다. 포함된 패키지와 해당 기능 호출을 구분했다. 최신 공식 slim digest의 amd64 이미지가 기존과 같으므로, 수정판이 발표된 3개 CVE의 OpenSSL 및 Zstandard 바이너리 4개를 Debian 보안 저장소에서 갱신한다. CI는 이 표에서 trixie 수정 판본이 “없음”인 Debian 13 HIGH 항목을 CVE와 바이너리 패키지 이름으로 대조한다. 수정 판본이 나온 항목은 표에 있어도 실패한다. 미등록 HIGH/CRITICAL과 기존 HIGH가 CRITICAL로 올라간 경우도 실패한다. 원본 스캔에는 이 표에 있는 항목도 전부 남는다. [컨테이너 진입점](../deploy/gateway/Dockerfile) · [TLS 설정](../src/serving_runtime/gateway/app.py) · [백엔드 전달](../src/serving_runtime/gateway/backend.py) · [요청 기록](../src/serving_runtime/gateway/request_records.py)
