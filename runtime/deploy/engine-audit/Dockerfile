# DEPRECATED / 사용 안 함 (2026-12-02):
# 파생 엔진 이미지 방식은 공식 vLLM 0.34.0 digest(REVIEWED_IMAGES["vllm"])와 달라져
# 사용하지 않습니다. 대신 공식 vLLM 0.34.0 이미지를 그대로 유지하고,
# deploy/gpu-lab/engine-audit.patch.yaml 또는 deploy/gpu-lab-split/engine-audit.patch.yaml의
# initContainer(install-byul-audit) + 읽기 전용 공유 볼륨 방식을 사용하세요.
#
# vLLM 0.34.0 engine image with the byul_audit general_plugins entry point installed.
#
# Build from runtime/ (the build context is the runtime project root):
#
#   docker build --platform linux/amd64 \
#     -f deploy/engine-audit/Dockerfile \
#     -t byul-vllm-audit:0.34.0-amd64 .
#
# Post-build verification inside the built image:
#
#   docker run --rm --entrypoint python3 byul-vllm-audit:0.34.0-amd64 -c \
#     "import importlib.metadata as m; eps = {e.name: e.value for e in m.entry_points(group='vllm.general_plugins')}; assert eps.get('byul_audit') == 'serving_runtime.audit_plugin.plugin:register', eps; print('OK:', eps['byul_audit'])"
#
# Base image digest matches docs/plan/09_테스트베드.md and target/launch_settings.py
# REVIEWED_IMAGES["vllm"] (vLLM 0.34.0). Base ENTRYPOINT, CMD and non-root runtime
# securityContext are preserved unchanged.
ARG VLLM_BASE_IMAGE=vllm/vllm-openai:v0.34.0@sha256:cf5b2fdd087eb4f6d261736967cc5cde974bd22ff4df50365f8fa419b6b4c484
FROM ${VLLM_BASE_IMAGE}

COPY pyproject.toml README.md /tmp/byul-runtime/
COPY src /tmp/byul-runtime/src

RUN python3 -m pip install --no-cache-dir --no-deps /tmp/byul-runtime \
    && rm -rf /tmp/byul-runtime \
    && python3 -c "import importlib.metadata as m; eps = {e.name: e.value for e in m.entry_points(group='vllm.general_plugins')}; assert eps.get('byul_audit') == 'serving_runtime.audit_plugin.plugin:register', eps"
