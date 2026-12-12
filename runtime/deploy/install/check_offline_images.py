"""Check image references using the target node's local CRI image service."""

import argparse
import re
import subprocess


def local_socket(value):
    if re.fullmatch(r"unix:///[A-Za-z0-9_./-]+", value) is None or ".." in value.split("/"):
        raise argparse.ArgumentTypeError("절대 경로의 로컬 unix 소켓만 선택할 수 있습니다.")
    return value


def image_reference(value):
    if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/:@-]{0,511}", value) is None:
        raise argparse.ArgumentTypeError("매니페스트에 확정한 이미지 참조를 지정하세요.")
    return value


def check_image(command, reference):
    try:
        result = subprocess.run(
            [*command, "inspecti", reference],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=8,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return result.returncode == 0


def main(argv=None):
    parser = argparse.ArgumentParser(description="오프라인 설치용 이미지 반입 확인")
    parser.add_argument("--endpoint", type=local_socket, required=True, help="kubelet이 사용하는 로컬 CRI 소켓")
    parser.add_argument("--image", type=image_reference, action="append", required=True, help="배포 이미지 참조, 각 이미지에 반복")
    args = parser.parse_args(argv)
    command = [
        "crictl",
        "--runtime-endpoint", args.endpoint,
        "--image-endpoint", args.endpoint,
        "--timeout", "5s",
    ]
    ready = True
    for number, reference in enumerate(dict.fromkeys(args.image), 1):
        found = check_image(command, reference)
        ready &= found
        print(f"이미지 {number} | {'확인' if found else '미반입 또는 조회 실패'}")
    return 0 if ready else 1


if __name__ == "__main__":
    raise SystemExit(main())
