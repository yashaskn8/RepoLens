"""Operator-only provisioning of the private K3s runtime database identity.

Run after migrations and checkpoint setup on the dedicated RepoLens database.
Never run from application startup. Secrets are read only from the environment.
"""
from __future__ import annotations

import os
import re

import psycopg
from psycopg import sql

ROLE = "repolens_runtime"


def provision() -> None:
    url = os.environ["DATABASE_URL"]
    password = os.environ["REPOLENS_RUNTIME_DB_PASSWORD"]
    if not re.fullmatch(r"[0-9a-f]{48,128}", password):
        raise ValueError("Expected operator-generated hex credential")
    with psycopg.connect(url, connect_timeout=10) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT current_database(), current_user")
            if cur.fetchone() != ("repolens", "repolens"):
                raise ValueError("Unexpected dedicated staging database authority")
            cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (ROLE,))
            if cur.fetchone() is None:
                cur.execute(sql.SQL("CREATE ROLE {} LOGIN").format(sql.Identifier(ROLE)))
            cur.execute(sql.SQL(
                "ALTER ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                "NOREPLICATION NOBYPASSRLS NOINHERIT CONNECTION LIMIT 12 PASSWORD {}"
            ).format(sql.Identifier(ROLE), sql.Literal(password)))
            cur.execute(
                "SELECT 1 FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.member "
                "WHERE r.rolname=%s", (ROLE,)
            )
            if cur.fetchone() is not None:
                raise ValueError("Runtime role must not inherit other authorities")
            cur.execute("REVOKE CREATE ON SCHEMA public FROM PUBLIC, repolens_runtime")
            cur.execute("REVOKE ALL PRIVILEGES ON DATABASE repolens FROM repolens_runtime")
            cur.execute("GRANT CONNECT, TEMPORARY ON DATABASE repolens TO repolens_runtime")
            cur.execute("GRANT USAGE ON SCHEMA public TO repolens_runtime")
            cur.execute("REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA public FROM repolens_runtime")
            cur.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO repolens_runtime")
            cur.execute("REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public FROM repolens_runtime")
            cur.execute("GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO repolens_runtime")
            cur.execute("REVOKE INSERT, UPDATE, DELETE ON TABLE public.alembic_version FROM repolens_runtime")
            cur.execute("REVOKE INSERT, UPDATE, DELETE ON TABLE public.checkpoint_migrations FROM repolens_runtime")
            cur.execute("SELECT has_schema_privilege(%s, 'public', 'CREATE'), "
                        "has_database_privilege(%s, 'repolens', 'CREATE')", (ROLE, ROLE))
            if cur.fetchone() != (False, False):
                raise ValueError("Runtime role retained DDL authority")


def main() -> int:
    try:
        provision()
    except Exception:
        print("Runtime database role provisioning failed; application must not start.")
        return 1
    print("Dedicated runtime database role provisioned.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
