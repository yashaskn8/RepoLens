ARG PYTHON_BASE
FROM ${PYTHON_BASE} AS build
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
WORKDIR /app
RUN pip install --no-cache-dir uv==0.12.10
COPY pyproject.toml uv.lock README.md ./
COPY app ./app
RUN uv sync --locked --no-dev --extra production --extra observability --no-editable --no-cache

FROM ${PYTHON_BASE} AS runtime
ARG SOURCE_COMMIT
LABEL org.opencontainers.image.source="https://github.com/yashaskn8/RepoLens" \
      org.opencontainers.image.revision="${SOURCE_COMMIT}"
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH"
WORKDIR /app
COPY --from=build /app/.venv ./.venv
COPY app ./app
COPY alembic ./alembic
COPY alembic.ini ./
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade libzstd1 \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /data /tmp/repolens && chown 10001:10001 /data /tmp/repolens
USER 10001:10001
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]

FROM runtime AS acquisition
USER 0
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
USER 10001:10001
ENTRYPOINT ["python", "-I", "-B", "-m", "app.execution.staging_workers"]
CMD ["--help"]

FROM runtime AS offline-trivy
COPY --from=verified_scanner_assets /trivy /usr/local/bin/trivy
COPY --from=verified_scanner_assets /trivy.yaml /opt/repolens/rules/trivy.yaml
COPY --from=verified_scanner_assets /db /opt/repolens/scanner-data/trivy/db

FROM runtime AS application
