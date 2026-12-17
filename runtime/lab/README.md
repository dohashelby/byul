# Runtime 실험 환경

제품 설치는 [첫 설치 준비](../deploy/install/첫_설치_준비.md)에서 시작한다. 아래 구성은 별도 시험 환경에서 사용한다. 명령의 기본 작업 위치는 `runtime/`이다.

| 환경 | 구성 |
|---|---|
| 로컬 kind | [모의 엔진과 시험 Pod](kind/manifests/lab.yaml) |
| CPU | [vLLM 시험](cpu-lab/README.md) |
| GPU | [기본 구성](gpu-lab/README.md)과 [SGLang 오버레이](gpu-lab-sglang/kustomization.yaml) |
| 노드 분리 | [최소 구성](gpu-lab-split/README.md)과 [전체 구성](gpu-lab-split-full/README.md) |
| 시험 전용 엔진 확장 | [LAB wheel 적용](gpu-lab-split-full-lab/README.md) |

실행 도구는 [labtools](../labtools/README.md)에 둔다. 기존 보고서의 경로를 현재 소스에서 찾을 때는 `deploy/` 아래 CPU·GPU 환경 이름을 `lab/` 아래에서 찾고, 로컬 kind 구성은 `lab/kind/`를 사용한다. 당시 시험을 그대로 재현할 때는 보고서가 지정한 커밋을 사용한다.
