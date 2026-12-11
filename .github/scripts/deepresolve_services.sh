#!/usr/bin/env bash
set -euo pipefail

# The caller has already entered the candidate's loopback-only network namespace
# and switched to its unprivileged account. This cluster is disposable.
python=$1
reports=$2
export PATH="/usr/lib/postgresql/16/bin:$PATH"
export PGHOST=127.0.0.1 PGPORT=55432 PGUSER=repolens
data="$HOME/postgres"
redis_port=56379
stop_services() {
  redis-cli -h 127.0.0.1 -p "$redis_port" shutdown nosave >/dev/null 2>&1 || true
  if [[ -f "$data/postmaster.pid" ]]; then pg_ctl -D "$data" -m immediate stop; fi
}
trap stop_services EXIT

initdb -D "$data" --no-locale --encoding=UTF8 --auth=trust --username="$PGUSER"
pg_ctl -D "$data" -l "$HOME/postgres.log" -o "-h $PGHOST -p $PGPORT -k $HOME" -w start
createdb repolens_ci
test "$(psql -X -v ON_ERROR_STOP=1 -d repolens_ci -Atc 'SHOW server_encoding')" = UTF8
psql -X -v ON_ERROR_STOP=1 -d repolens_ci -c 'CREATE EXTENSION vector' \
  -c "SELECT extversion FROM pg_extension WHERE extname = 'vector'"
redis-server --bind 127.0.0.1 --port "$redis_port" --save '' --appendonly no \
  --daemonize yes --pidfile "$HOME/redis.pid" --logfile "$HOME/redis.log"
test "$(redis-cli -h 127.0.0.1 -p "$redis_port" ping)" = PONG
export REPOLENS_POSTGRES_TEST_URL="postgresql://$PGUSER@$PGHOST:$PGPORT/repolens_ci"

status=0
TEST_POSTGRES_URL="$REPOLENS_POSTGRES_TEST_URL" PGVECTOR_TEST_URL="$REPOLENS_POSTGRES_TEST_URL" \
REPOLENS_POSTGRES_TEST_ALLOW_SCHEMA_RESET=1 ENABLE_PGVECTOR=true REDIS_URL="redis://127.0.0.1:$redis_port/0" \
  "$python" -m pytest -q -ra -m integration tests/test_postgres_integration.py tests/test_postgres_signed_scan.py \
    tests/test_pgvector_index.py tests/test_checkpoint_recovery.py tests/test_redis_service.py \
    --junitxml="$reports/integration.xml" || status=1
AI_EXECUTION_MODE=DETERMINISTIC "$python" -m pytest -q -ra tests/test_causal_investigation.py \
  --junitxml="$reports/causal-postgres.xml" || status=1
exit "$status"
