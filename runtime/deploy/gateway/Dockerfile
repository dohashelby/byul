# serving-runtime Gateway image for the formal GPU lab (deploy/gpu-lab).
#
# The runtime uses the Python standard library only. Its wheel is built
# offline. The image build needs the Debian repositories for security updates.
# Override the pinned base explicitly when verifying a new base:
#
#   docker build -f deploy/gateway/Dockerfile \
#     --build-arg PYTHON_IMAGE=python:3.12-slim@sha256:<digest> \
#     -t serving-gateway:<version> .
#
# Run from runtime/ (the build context is the runtime project root).
# Unlike deploy/lab/Dockerfile this image carries no test assets or probe files.
ARG PYTHON_IMAGE=python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
FROM ${PYTHON_IMAGE} AS product-source
COPY src/serving_runtime /shared/serving_runtime
COPY deploy/gateway/customer/product_source.py /product_source.py
# A private checkout may have owner-only files. The final Gateway runs as UID 10000.
RUN python /product_source.py /shared/serving_runtime /customer/serving_runtime \
    && chmod -R a+rX /customer/serving_runtime

FROM ${PYTHON_IMAGE}

# Debian has published fixes ahead of the upstream slim image rebuild.
# Require a fixed version even if the mirror returns stale package indexes.
RUN set -eu; \
    apt-get -o APT::Update::Error-Mode=any -o Acquire::Retries=2 update; \
    apt-get install -y --no-install-recommends --only-upgrade \
        libc6 libc-bin libssl3t64 libzstd1 openssl openssl-provider-legacy login.defs passwd; \
    for package in login.defs passwd; do \
        dpkg --compare-versions "$(dpkg-query -W -f='${Version}' "$package")" ge '1:4.17.5-0+deb13u1'; \
    done; \
    for package in libc6 libc-bin; do \
        dpkg --compare-versions "$(dpkg-query -W -f='${Version}' "$package")" ge '2.41-12+deb13u6'; \
    done; \
    for package in libssl3t64 openssl openssl-provider-legacy; do \
        dpkg --compare-versions "$(dpkg-query -W -f='${Version}' "$package")" ge '3.5.10-1~deb13u1'; \
    done; \
    dpkg --compare-versions "$(dpkg-query -W -f='${Version}' libzstd1)" ge '1.5.7+dfsg-1+deb13u1'; \
    apt-get purge -y mount; \
    rm -rf /var/lib/apt/lists/*

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/serving-runtime

COPY --from=product-source /customer/serving_runtime /opt/serving-runtime/serving_runtime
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

# Debian 13 has no fix for the SQLite shell and quilt source extraction
# findings. Keep the affected tools out of both build and runtime paths.
RUN set -eu; \
    for tool in sqlite3 dpkg-source; do \
        if command -v "$tool" >/dev/null; then echo "Unexpected tool: $tool" >&2; exit 1; fi; \
    done; \
    test ! -e /usr/share/perl5/Dpkg/Source/Package/V3/Quilt.pm; \
    python -c "import sqlite3; sqlite3.connect(':memory:').close()"

USER 10000:10000
ENTRYPOINT ["python", "-m", "serving_runtime"]
CMD ["--help"]
