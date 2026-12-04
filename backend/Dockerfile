ARG PYTHON_BASE
FROM ${PYTHON_BASE} AS python-base
RUN apk add --no-cache python-3.12 ca-certificates-bundle \
    && ln -sf /usr/bin/python3.12 /usr/bin/python \
    && ln -sf /usr/bin/python3.12 /usr/bin/python3

FROM python-base AS build
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy
WORKDIR /app
RUN apk add --no-cache py3.12-pip \
    && python3.12 -m pip install --no-cache-dir --break-system-packages uv==0.12.10
COPY pyproject.toml uv.lock README.md ./
COPY app ./app
RUN uv sync --python /usr/bin/python3.12 --locked --no-dev --extra production --extra observability --no-editable --no-cache

FROM python-base AS runtime
ARG SOURCE_COMMIT
LABEL org.opencontainers.image.source="https://github.com/yashaskn8/RepoLens" \
      org.opencontainers.image.revision="${SOURCE_COMMIT}"
ENV REPOLENS_SOURCE_REVISION=${SOURCE_COMMIT} PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 \
    PATH="/app/.venv/bin:$PATH"
WORKDIR /app
COPY --from=build /app/.venv ./.venv
COPY app ./app
COPY alembic ./alembic
COPY alembic.ini ./
RUN mkdir -p /data /tmp/repolens && chown 10001:10001 /data /tmp/repolens
USER 10001:10001
EXPOSE 8000
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
