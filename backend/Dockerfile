ARG PYTHON_BASE
FROM ${PYTHON_BASE} AS build
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
WORKDIR /app
RUN apk add --no-cache python-3.12 py3.12-pip ca-certificates-bundle \
    && python3.12 -m pip install --no-cache-dir --break-system-packages uv==0.12.10
COPY pyproject.toml uv.lock README.md ./
COPY app ./app
RUN uv sync --python /usr/bin/python3.12 --locked --no-dev --extra production --extra observability --no-editable --no-cache

FROM ${PYTHON_BASE} AS runtime
ARG SOURCE_COMMIT
LABEL org.opencontainers.image.source="https://github.com/yashaskn8/RepoLens" \
      org.opencontainers.image.revision="${SOURCE_COMMIT}"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH"
WORKDIR /app
RUN apk add --no-cache python-3.12 ca-certificates-bundle \
    && ln -sf /usr/bin/python3.12 /usr/bin/python \
    && ln -sf /usr/bin/python3.12 /usr/bin/python3 \
    && mkdir -p /data /tmp/repolens && chown 10001:10001 /data /tmp/repolens
COPY --from=build /app/.venv ./.venv
COPY app ./app
COPY alembic ./alembic
COPY alembic.ini ./
USER 10001:10001
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

FROM runtime AS acquisition
USER 0
RUN apk add --no-cache git
USER 10001:10001
ENTRYPOINT ["python", "-I", "-B", "-m", "app.execution.staging_workers"]
CMD ["--help"]

FROM runtime AS offline-trivy
COPY --from=verified_scanner_assets /rootfs/ /

FROM build AS semgrep-runtime
ADD --checksum=sha256:6ed5b3ab6542d5b6ca29d44e227362160427ab13019c52a03ebfcc8f63c4087d \
    https://files.pythonhosted.org/packages/23/4e/53440a11d62a050753c9090cf0be6a0f961a3488c728e57ebd0e86bea479/semgrep-1.188.0-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-manylinux_2_34_aarch64.whl /tmp/semgrep-upstream.whl
ADD --checksum=sha256:20c17d8b8c48a600800dfd14f95d5cb9ff47066a9641ddeab48dc54aec96e331 \
    https://raw.githubusercontent.com/semgrep/semgrep/009c04115dde67c5ebc25d35e19a00507067b7f2/LICENSE /tmp/semgrep-LICENSE
COPY semgrep-arm64-requirements.txt patch_semgrep_wheel.py /tmp/
RUN uv venv --python /usr/bin/python3.12 /opt/repolens/semgrep \
    && /usr/bin/python3.12 /tmp/patch_semgrep_wheel.py /tmp/semgrep-upstream.whl /tmp/semgrep-LICENSE \
       /tmp/semgrep-1.188.0-1repolens-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-manylinux_2_34_aarch64.whl \
    && uv pip sync --python /opt/repolens/semgrep/bin/python --require-hashes --only-binary :all: --no-cache /tmp/semgrep-arm64-requirements.txt \
    && uv pip check --python /opt/repolens/semgrep/bin/python

FROM offline-trivy AS offline-scanners
USER 0
RUN apk add --no-cache libstdc++ libgcc
COPY --from=semgrep-runtime /opt/repolens/semgrep /opt/repolens/semgrep
USER 10001:10001

FROM runtime AS application
