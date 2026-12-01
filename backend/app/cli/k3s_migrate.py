"""Private deployment bootstrap with secret-safe stage diagnostics."""
from __future__ import annotations

import subprocess
import sys


def main() -> int:
    stages = (
        ("preflight", ["-m", "app.cli.production_preflight"]),
        ("alembic", ["-m", "alembic", "upgrade", "head"]),
        ("checkpointer", ["-m", "app.agents.checkpointer_cli", "setup"]),
        ("runtime-role", ["-m", "app.cli.provision_staging_runtime_role"]),
    )
    for name, args in stages:
        print(f"Migration stage {name}: starting", flush=True)
        try:
            # Subprocess errors can contain connection credentials. Only
            # stage names and exit status are sent to public CI logs.
            result = subprocess.run([sys.executable, *args], stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, timeout=120, check=False)
        except subprocess.TimeoutExpired:
            print(f"Migration stage {name}: deadline exceeded", flush=True)
            return 1
        if result.returncode:
            print(f"Migration stage {name}: failed (exit {result.returncode})", flush=True)
            if name == "checkpointer":
                categories = {
                    10: "DEPENDENCY_IMPORT",
                    11: "CHECKPOINT_CONFIGURATION_OR_CONNECTION",
                    12: "FILESYSTEM_PERMISSION",
                    13: "OS_ERROR",
                    14: "DATABASE_PERMISSION",
                    15: "DATABASE_SCHEMA_CONFLICT",
                    16: "DATABASE_CONNECTION",
                    17: "UNCLASSIFIED_SETUP_FAILURE",
                }
                print("Checkpoint failure category: " +
                      categories.get(result.returncode, "ENTRYPOINT_FAILURE"), flush=True)
            return 1
        print(f"Migration stage {name}: complete", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
