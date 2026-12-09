# Bounded resource and transaction protocol reasoning

DeepResolve models three closed standard-library protocols: empty StringIO
streams, locally created non-reentrant locks, and in-memory SQLite connections
with legacy transaction control and isolation_level=None. It tracks aliases,
state changes, conditional branches and supported stream context cleanup.
Six conditional witness codes distinguish invalid stream use, unlocked release,
local blocking reacquisition, closed connections, nested BEGIN, and SQL
COMMIT/ROLLBACK without an active transaction. Idle connection.commit() is
not treated as a SQL COMMIT failure.

No target source, database, file, or thread is executed by the analyzer.
Fixed test-owned standard-library objects provide independent behavior
oracles. The local isolated suite passed 324 tests (28 new cases). Imported
bindings, legacy transaction semantics and closed local ownership are explicit
assumptions. Unsupported calls, exceptions, nonlocal ownership and multiline
operations abstain. The certificate is conditional and cannot promote an
incident cause. General inter-thread scheduling, resource leak proofs,
SQLAlchemy transaction-state diagnosis, SMT, cross-module protocol reasoning
and production qualification remain incomplete.

References: Python 3.12 io and threading documentation; SQLite transaction
documentation; Python 3.12 sqlite3 legacy transaction control documentation.
