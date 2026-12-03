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

FROM offline-trivy AS offline-scanners
USER 0
# Keep the distributable binary within the existing worker asset limit.
RUN apk add --no-cache tree-sitter libzstd1 libev gmp libcurl-openssl4 libpcre2-8-0 libelf libbz2-1 zlib xz libunwind libstdc++ libgcc \
    && apk add --no-cache --virtual .scanner-build binutils \
    && strip --strip-all /usr/local/bin/osemgrep \
    && test "$(wc -c < /usr/local/bin/osemgrep)" -le 268435456 \
    && apk del .scanner-build
USER 10001:10001

FROM runtime AS application
