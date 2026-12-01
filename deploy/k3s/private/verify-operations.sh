#!/usr/bin/env bash
# Real positive/negative policy and restore checks for disposable CI only.
set -euo pipefail
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted ]]
n() { sudo k3s kubectl -n repolens-private "$@"; }
out="${1:-k3s-evidence}"
mkdir -p "$out"
backend=$(n get pod -l app=backend -o jsonpath='{.items[0].metadata.name}')
frontend=$(n get pod -l app=frontend -o jsonpath='{.items[0].metadata.name}')
db_ip=$(n get pod postgres-0 -o jsonpath='{.status.podIP}')
# Verify the actual application login, including the absence of schema authority.
n exec -i "$backend" -- python - <<'PY'
import os, psycopg
with psycopg.connect(os.environ["DATABASE_URL"], connect_timeout=10) as conn:
    with conn.cursor() as cur:
        cur.execute("SELECT current_user, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls FROM pg_roles WHERE rolname=current_user")
        assert cur.fetchone() == ("repolens_runtime", False, False, False, False, False)
        cur.execute("SELECT has_schema_privilege(current_user,'public','CREATE'), has_database_privilege(current_user,current_database(),'CREATE'), has_table_privilege(current_user,'public.alembic_version','UPDATE')")
        assert cur.fetchone() == (False, False, False)
        cur.execute("SELECT version_num FROM alembic_version")
        assert cur.fetchone()
PY
printf '%s\n' '{"runtime_non_superuser":true,"schema_create_denied":true,"database_create_denied":true,"migration_history_update_denied":true,"migration_history_read_allowed":true}' > "$out/database-role.json"
# Positive control: same destination and port, authorized backend must reach it.
n exec "$backend" -- python -c 'import socket,sys; socket.create_connection((sys.argv[1],5432),timeout=5).close()' "$db_ip"
# Negative control: a frontend without DB access must not reach the same endpoint.
n exec "$frontend" -- node -e '
const net=require("net");
const s=net.createConnection({host:process.argv[1],port:5432});
let settled=false;
const finish=(code)=>{if(settled)return;settled=true;s.destroy();process.exit(code)};
s.once("connect",()=>finish(1));
s.once("error",()=>finish(0));
s.setTimeout(5000,()=>finish(0));
' "$db_ip"
# Recheck positive control so a database outage cannot count as isolation.
n exec "$backend" -- python -c 'import socket,sys; socket.create_connection((sys.argv[1],5432),timeout=5).close()' "$db_ip"
printf '%s\n' '{"allowed_backend_to_postgres":true,"denied_frontend_to_same_postgres":true,"positive_control_rechecked":true}' > "$out/network-controls.json"
# Restore a real backup of the disposable migrated DB into a separate DB.
# Never publish the dump, credentials, or SQL contents as Actions artifacts.
work=$(mktemp -d)
chmod 700 "$work"
cleanup() {
  n exec postgres-0 -- dropdb -U repolens --if-exists repolens_restore_probe >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT
n exec postgres-0 -- pg_dump -U repolens -d repolens --format=custom --no-owner --no-acl > "$work/database.dump"
test -s "$work/database.dump"
n exec postgres-0 -- createdb -U repolens repolens_restore_probe
n exec -i postgres-0 -- pg_restore -U repolens --exit-on-error --no-owner --no-acl -d repolens_restore_probe < "$work/database.dump"
sql="SELECT version_num FROM alembic_version ORDER BY version_num"
source_revision=$(n exec postgres-0 -- psql -U repolens -d repolens -Atqc "$sql")
restored_revision=$(n exec postgres-0 -- psql -U repolens -d repolens_restore_probe -Atqc "$sql")
test -n "$source_revision"
test "$source_revision" = "$restored_revision"
schema_sql="SELECT tablename FROM pg_tables WHERE schemaname='public' ORDER BY tablename"
n exec postgres-0 -- psql -U repolens -d repolens -Atqc "$schema_sql" > "$work/source"
n exec postgres-0 -- psql -U repolens -d repolens_restore_probe -Atqc "$schema_sql" > "$work/restored"
diff -q "$work/source" "$work/restored"
n exec postgres-0 -- dropdb -U repolens repolens_restore_probe
printf '%s\n' '{"disposable_database_dump_restore":true,"migration_revision_matches":true,"public_table_inventory_matches":true,"off_host_backup_verified":false}' > "$out/database-restore.json"
