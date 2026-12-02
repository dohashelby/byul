# serving-runtime Gateway image for the formal GPU lab (deploy/gpu-lab).
#
# The runtime uses the Python standard library only, so the package is copied
# as source instead of installed: the build needs no network and no build
# backend download. Pin the base image by digest when building:
#
#   docker build -f deploy/gateway/Dockerfile \
#     --build-arg PYTHON_IMAGE=python:3.12-slim@sha256:<digest> \
#     -t serving-gateway:<version> .
#
# Run from runtime/ (the build context is the runtime project root).
# Unlike deploy/lab/Dockerfile this image carries no test assets or probe files.
ARG PYTHON_IMAGE=python:3.12-slim
FROM ${PYTHON_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/serving-runtime

COPY src/serving_runtime /opt/serving-runtime/serving_runtime
COPY pyproject.toml /tmp/pyproject.toml
COPY deploy/gateway/build_wheel.py /tmp/build_wheel.py

# Build minimal dist-info (including entry_points.txt) AND a deterministic
# offline pure-Python wheel under /opt/serving-runtime/dist so the same
# approved Gateway image can also serve as the engine Pod's initContainer
# (`pip install --no-deps --no-index --target /opt/byul-audit-plugin`).
# UID 10000 is a project choice: plan appendix I.4 fixes 10001 (engine),
# 10002 (acquire) and 10003 (probe) but does not name a Gateway UID.
RUN python /tmp/build_wheel.py \
        --pyproject /tmp/pyproject.toml \
        --src /opt/serving-runtime/serving_runtime \
        --dist-dir /opt/serving-runtime/dist \
        --dist-info-dir /opt/serving-runtime \
    && rm /tmp/pyproject.toml /tmp/build_wheel.py \
    && groupadd --gid 10000 gateway \
    && useradd --uid 10000 --gid gateway --no-create-home --shell /usr/sbin/nologin gateway

USER 10000:10000
ENTRYPOINT ["python", "-m", "serving_runtime"]
CMD ["--help"]
