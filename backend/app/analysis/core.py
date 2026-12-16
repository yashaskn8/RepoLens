"""RepoLens-owned deterministic security checks that require no external binary."""

from __future__ import annotations

import ast
import hashlib
import re
import time
from pathlib import Path
from typing import Any

from app.agent_runtime.semantic_core import (
    _find_fd_producer_functions,
    detect_python_resource_and_finally_defects,
)
from app.analysis.javascript_correctness import javascript_semantic_defects
from app.analysis.python_correctness import asyncio_import_available, python_correctness_findings, source_tree
from app.analysis.python_coroutine_flow import cross_file_coroutine_findings
from app.analysis.schemas import ScannerResult, StaticFinding, ToolStatus
from app.ingestion.attestation import match_attested_bytes
from app.execution.cooperative import check_stop_requested
from app.ingestion.schemas import RepositoryManifest
from app.schemas.enums import Severity
from app.schemas.evidence import Evidence

_MAX_CORE_FILE_BYTES = 1_048_576
_CROSS_FILE_LRU_CAPACITY = 256
_GATEWAY_AUTH_RE = re.compile(
    r"(?:konghq\.com/plugins:.*(?:jwt|openid|oauth|auth[-_])|auth-url:|forwardauth|oauth2-proxy)",
    re.IGNORECASE,
)
_SENSITIVE_HEADER_PARTS = ("tenant", "role", "user-id", "user_id", "identity")
_VERIFIED_IDENTITY_MARKERS = (
    "decode_token(", "jwt.decode(", "verify_jwt(", "verify_token(",
    "validate_token(", "verify_signed_identity(", "get_current_user(",
    "authenticate_identity(",
)
_AUTHORIZATION_USE_MARKERS = (
    "allowed_roles", "permission", "authoriz", "tenant_id_context.set(",
    "current_tenant_id.set(", "set_config(", ".where(",
    "tenant_id=", "user_id=", "roles.split(", "role.split(",
)
_SENSITIVE_ASSIGNMENT = re.compile(
    r"^\s*(?P<key>[A-Za-z_][A-Za-z0-9_-]*)"
    r"\s*[:=]\s*(?P<value>.+?)\s*$",
    re.IGNORECASE,
)
_CONFIG_SUFFIXES = {
    ".tf", ".tfvars", ".yaml", ".yml", ".toml", ".ini",
    ".conf", ".rules", ".tpl", ".mako", ".sh", ".bash",
}


def _call_name(node: ast.Call) -> str:
    try:
        return ast.unparse(node.func)
    except Exception:
        return ""


def _header_name_from_default(default: ast.AST | None, variable_name: str) -> str | None:
    if not isinstance(default, ast.Call) or _call_name(default).rsplit(".", 1)[-1] != "Header":
        return None
    alias = next(
        (
            keyword.value.value
            for keyword in default.keywords
            if keyword.arg == "alias"
            and isinstance(keyword.value, ast.Constant)
            and isinstance(keyword.value.value, str)
        ),
        None,
    )
    return alias or variable_name.replace("_", "-")


def _assignment_header_sources(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[tuple[str, str, int]]:
    sources: list[tuple[str, str, int]] = []
    positional = list(node.args.posonlyargs) + list(node.args.args)
    defaults = [None] * (len(positional) - len(node.args.defaults)) + list(node.args.defaults)
    for argument, default in zip(positional, defaults):
        header = _header_name_from_default(default, argument.arg)
        if header and any(part in header.lower() for part in _SENSITIVE_HEADER_PARTS):
            sources.append((argument.arg, header, getattr(default, "lineno", argument.lineno)))

    for assignment in ast.walk(node):
        if not isinstance(assignment, (ast.Assign, ast.AnnAssign)) or assignment.value is None:
            continue
        targets = assignment.targets if isinstance(assignment, ast.Assign) else [assignment.target]
        target_names = [target.id for target in targets if isinstance(target, ast.Name)]
        if not target_names:
            continue
        for call in (item for item in ast.walk(assignment.value) if isinstance(item, ast.Call)):
            if not isinstance(call.func, ast.Attribute) or call.func.attr != "get":
                continue
            owner = ast.unparse(call.func.value).lower()
            if not owner.endswith("headers") or not call.args:
                continue
            header_arg = call.args[0]
            if not isinstance(header_arg, ast.Constant) or not isinstance(header_arg.value, str):
                continue
            header = header_arg.value
            if any(part in header.lower() for part in _SENSITIVE_HEADER_PARTS):
                sources.extend((target, header, assignment.lineno) for target in target_names)
    return sources


def _authorization_header_findings(path: str, text: str, tree: ast.Module, *, gateway_auth_visible: bool) -> list[StaticFinding]:
    findings: list[StaticFinding] = []
    source_lines = text.splitlines()
    for function in (node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))):
        segment = "\n".join(source_lines[function.lineno - 1 : getattr(function, "end_lineno", function.lineno)]).lower()
        if any(marker in segment for marker in _VERIFIED_IDENTITY_MARKERS):
            continue
        if not any(marker in segment for marker in _AUTHORIZATION_USE_MARKERS):
            continue
        for variable, header, source_line in _assignment_header_sources(function):
            if len(re.findall(rf"\b{re.escape(variable.lower())}\b", segment)) < 2:
                continue
            header_lower = header.lower()
            boundary = "tenant isolation" if "tenant" in header_lower else "authorization" if "role" in header_lower else "user identity"
            severity = Severity.CRITICAL if any(part in header_lower for part in ("tenant", "role")) else Severity.HIGH
            detector_id = f"python.security.client-controlled-{boundary.replace(' ', '-')}"
            findings.append(
                StaticFinding(
                    tool="repolens-core",
                    rule_id=detector_id,
                    title=f"Client-controlled header drives {boundary}",
                    description=(
                        f"Request header {header!r} is used as {boundary} input in {function.name!r} "
                        "without a visible cryptographically verified identity derivation in that boundary."
                    ),
                    severity=severity,
                    category="authorization",
                    evidence=Evidence(
                        file_path=path,
                        start_line=source_line,
                        end_line=min(getattr(function, "end_lineno", source_line), source_line + 16),
                        context_notes=(
                            f"source=HTTP header {header}; use={boundary}; "
                            f"verified_identity_boundary=absent; gateway_authentication_visible={gateway_auth_visible}"
                        ),
                    ),
                    mitigation="Derive identity and tenant/role claims from a verified token or trusted gateway assertion; reject direct client assertions.",
                    confidence="HIGH",
                    source_tool="repolens-core",
                    detector_id=detector_id,
                    detector_kind="static_scanner",
                    raw_details={
                        "header": header,
                        "boundary": boundary,
                        "function": function.name,
                        "gateway_authentication_visible": gateway_auth_visible,
                    },
                )
            )
    return findings


_PATH_REFERENCE_SUFFIXES = (
    ".json", ".pem", ".key", ".crt", ".cer", ".p12", ".pfx", ".pub",
    ".yaml", ".yml", ".toml", ".ini", ".conf", ".env", ".txt",
)
_NON_PROD_CONFIG_RE = re.compile(
    r"(?:^|/)(?:tests?|testing|docs?|doc|examples?|fixtures?|benchmarks?|\.github/workflows|docker-compose[^/]*)(?:/|$)",
    re.IGNORECASE,
)
_REAL_SECRET_PREFIXES = ("ghp_", "github_pat_", "akia", "asia", "sk_live_", "aiza", "xoxb-", "xoxp-", "-----begin")


def _looks_like_real_secret(value: str) -> bool:
    """Return True if value resembles a high-entropy or provider-issued secret (not a dev/CI word)."""
    low = value.lower()
    if any(low.startswith(prefix) for prefix in _REAL_SECRET_PREFIXES):
        return True
    if any(marker in low for marker in ("test", "ci-", "ci_", "localhost", "example", "not-a-secret", "not_a_secret")):
        return False
    classes = (
        any("a" <= ch <= "z" for ch in value)
        + any("A" <= ch <= "Z" for ch in value)
        + any("0" <= ch <= "9" for ch in value)
        + any(not ch.isalnum() for ch in value)
    )
    return len(value) >= 16 and classes >= 3


def _is_obvious_reference_or_placeholder(value: str) -> bool:
    normalized = value.strip().lower()
    if not normalized:
        return True
    # Shell command substitutions, env-var references, template expressions, or runtime lookups
    if (
        "$(" in normalized
        or "`" in normalized
        or normalized.startswith("$")
        or any(marker in normalized for marker in (
            "${", "{{", "var.", "local.", "module.", "secretkeyref",
            "valuefrom", "getenv", "env(", "os.environ", "quote(",
            "secret_string", ".result", "secrets.", "ssm:", "kms:", "vault:",
        ))
    ):
        return True
    # Filesystem paths to key/credential files are path references, not embedded secret material
    if normalized.startswith(("~/", "/", "./", "../")) or (
        ("/" in normalized or "\\" in normalized) and normalized.endswith(_PATH_REFERENCE_SUFFIXES)
    ):
        return True
    return (
        normalized.startswith(("data.", "aws_", "azurerm_", "google_", "random_", "vault_"))
        or normalized in {
            "postgres", "password", "secret", "admin", "root", "localhost",
            "not-a-secret", "not_a_secret", "notasecret", "no-secret",
            "adminpass", "testpass", "changeme", "change-me", "insecure",
        }
        or normalized.startswith((
            "<", "your_", "your-", "example", "placeholder", "changeme",
            "change-me", "change_me", "dummy", "test_", "dev_", "dev-", "fake_", "fake-",
            "mock_", "mock-", "sample_", "sample-", "not-a-secret", "not_a_secret",
        ))
        or set(normalized) <= {"x", "*", "-", "_"}
    )


def _is_sensitive_assignment_key(key: str) -> bool:
    normalized = key.lower().replace("-", "_")
    # Identifiers and authenticator metadata are not credential material.
    compact = normalized.replace("_", "")
    if compact.endswith(("credentialid", "credentialdevicetype", "credentialbackedup")):
        return False
    if normalized.endswith(("secret_id", "secret_name", "secret_ref", "secret_path", "secret_arn", "secret_string")):
        return False
    return (
        any(marker in normalized for marker in ("password", "passwd", "credential"))
        or normalized == "secret"
        or normalized.endswith(("_api_key", "_admin_key", "_signing_key", "_secret_key", "_client_secret", "_private_key"))
        or normalized in {"api_key", "admin_key", "signing_key", "secret_key", "client_secret", "private_key"}
    )


def _literal_assignment_value(raw_value: str) -> str | None:
    """Return a fixed scalar value without retaining comments or quote syntax."""
    value = raw_value.strip()
    if not value:
        return None
    if value[0] in {"\"", "'"}:
        quote = value[0]
        end = value.find(quote, 1)
        if end < 0 or value[end + 1 :].strip().split("#", 1)[0].strip():
            return None
        value = value[1:end]
    else:
        value = value.split(" #", 1)[0].strip()
        # A flow collection or block scalar header is not itself a literal.
        # This lexical check does not interpret multiline YAML or nested values.
        if value.startswith(("{", "[", "|", ">")):
            return None
    return value if len(value) >= 8 else None


def _hardcoded_credential_findings(path: str, text: str, *, structured_assignments=None) -> list[StaticFinding]:
    if Path(path).suffix.lower() not in _CONFIG_SUFFIXES:
        return []
    findings: list[StaticFinding] = []
    normalized_path = path.lower().replace("\\", "/")
    is_non_prod = bool(_NON_PROD_CONFIG_RE.search(normalized_path))
    # Use a structured syntax tree for valid YAML. The bounded lexical
    # fallback remains useful for templates and other configuration formats,
    # but the semantic verifier does not confirm unsupported YAML syntax.
    assignments = structured_assignments
    if assignments is None and Path(path).suffix.lower() in {".yaml", ".yml"}:
        from app.analysis.config_context import ContextUnknown, scalar_assignments
        try:
            assignments = scalar_assignments(text)
        except ContextUnknown:
            pass
    if assignments is None:
        assignments = []
        for line_number, line in enumerate(text.splitlines(), 1):
            match = _SENSITIVE_ASSIGNMENT.match(line)
            if match:
                assignments.append((match.group("key"), _literal_assignment_value(match.group("value")), line_number, line_number))
    for key, value, line_number, end_line in assignments:
        if not _is_sensitive_assignment_key(key) or value is None or len(value) < 8 or _is_obvious_reference_or_placeholder(value):
            continue
        if is_non_prod and not _looks_like_real_secret(value):
            continue
        detector_id = f"iac.security.hardcoded-{key.lower().replace('-', '_')}"
        findings.append(
            StaticFinding(
                tool="repolens-core",
                rule_id=detector_id,
                title="Hardcoded infrastructure credential",
                description=f"Infrastructure/configuration field {key!r} contains a fixed credential value rather than a runtime secret reference.",
                severity=Severity.HIGH,
                category="secret",
                evidence=Evidence(
                    file_path=path,
                    start_line=line_number,
                    end_line=end_line,
                    context_notes=f"sensitive_field={key}; fixed_value=true; value_redacted=true",
                ),
                mitigation="Generate and inject the credential through a managed secret reference; rotate any deployed fixed value.",
                confidence="HIGH",
                source_tool="repolens-secret",
                detector_id=detector_id,
                detector_kind="deterministic_secret",
                raw_details={"sensitive_field": key, "value_redacted": True},
            )
        )
    return findings


_SAFE_STRING_PROPAGATORS = frozenset({
    "str", "format", "strip", "lstrip", "rstrip", "lower", "upper", "replace", "join",
})
_SANITIZER_CALL_MARKERS = (
    "sanit", "clean", "escape", "quote", "validate", "allowlist", "resolve_safe", "safe_path",
)
_SHELL_COMMAND_SINKS = frozenset({
    "subprocess.run",
    "subprocess.call",
    "subprocess.popen",
    "subprocess.check_call",
    "subprocess.check_output",
})
_DIRECT_SHELL_SINKS = frozenset({"os.system", "os.popen"})
_SQL_EXECUTE_NAMES = frozenset({"execute", "executemany", "executescript"})
_SQL_KEYWORD_RE = re.compile(
    r"\b(?:SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER|SET|PRAGMA|WITH|MERGE|TRUNCATE|GRANT|REVOKE|REPLACE)\b",
    re.IGNORECASE,
)
_DB_RECEIVER_MARKERS = (
    "cursor", "cur", "conn", "connection", "db", "session", "engine",
    "tx", "txn", "sqlite", "psycopg", "mysql", "postgres", "pg", "sql",
)
_NON_DB_RECEIVER_MARKERS = (
    "executor", "pool", "thread", "process", "task", "job", "cmd",
    "command", "cli", "runner", "workflow", "pipeline", "action", "hook", "step",
)


def _string_literals_in(node: ast.AST | None) -> str:
    if node is None:
        return ""
    parts = [
        item.value
        for item in ast.walk(node)
        if isinstance(item, ast.Constant) and isinstance(item.value, str)
    ]
    return " ".join(parts)


def _looks_like_sql_sink(callee: str, query_arg: ast.AST | None, sql_vars: set[str]) -> bool:
    if query_arg is not None and _SQL_KEYWORD_RE.search(_string_literals_in(query_arg)):
        return True
    if isinstance(query_arg, ast.Name) and query_arg.id in sql_vars:
        return True
    receiver = callee.rsplit(".", 1)[0] if "." in callee else ""
    if any(bad in receiver for bad in _NON_DB_RECEIVER_MARKERS):
        return False
    return any(marker in receiver for marker in _DB_RECEIVER_MARKERS)


def _allowlist_guarded_names(stmt: ast.stmt) -> set[str]:
    """Identify parameters validated by an explicit membership/allowlist guard that raises or returns."""
    guarded: set[str] = set()
    if isinstance(stmt, ast.Assert) and isinstance(stmt.test, ast.Compare):
        if (
            isinstance(stmt.test.left, ast.Name)
            and len(stmt.test.ops) == 1
            and isinstance(stmt.test.ops[0], ast.In)
        ):
            guarded.add(stmt.test.left.id)
    elif isinstance(stmt, ast.If) and isinstance(stmt.test, ast.Compare):
        if (
            isinstance(stmt.test.left, ast.Name)
            and len(stmt.test.ops) == 1
            and isinstance(stmt.test.ops[0], ast.NotIn)
            and any(isinstance(s, (ast.Raise, ast.Return)) for s in stmt.body)
        ):
            guarded.add(stmt.test.left.id)
    return guarded


def _referenced_names(node: ast.AST | None) -> set[str]:
    """Collect data-flowing Name references, excluding control-only ternary conditions."""
    if node is None:
        return set()
    names: set[str] = set()
    stack: list[ast.AST] = [node]
    while stack:
        cur = stack.pop()
        if isinstance(cur, ast.Name):
            names.add(cur.id)
        elif isinstance(cur, ast.IfExp):
            # In `A if cond else B`, only `A` and `B` contribute value data.
            stack.append(cur.body)
            stack.append(cur.orelse)
        else:
            stack.extend(ast.iter_child_nodes(cur))
    return names


def _is_dynamic_string_expr(node: ast.AST | None) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    return bool(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
    )


def _is_unsanitized_taint_rhs(value: ast.AST, tainted: set[str]) -> bool:
    """Return True only if RHS propagates taint without opaque or sanitizer calls."""
    if not (_referenced_names(value) & tainted):
        return False
    for call in (item for item in ast.walk(value) if isinstance(item, ast.Call)):
        callee = _call_name(call).lower()
        short = callee.rsplit(".", 1)[-1]
        if any(marker in callee for marker in _SANITIZER_CALL_MARKERS):
            return False
        if short not in _SAFE_STRING_PROPAGATORS:
            return False
    return True


def _function_statements(node: ast.FunctionDef | ast.AsyncFunctionDef) -> list[ast.stmt]:
    """Yield statements inside a function body in source order without entering nested defs."""
    stmts: list[ast.stmt] = []

    def visit_block(body: list[ast.stmt]) -> None:
        for stmt in body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            stmts.append(stmt)
            for child_attr in ("body", "orelse", "finalbody"):
                nested = getattr(stmt, child_attr, None)
                if isinstance(nested, list):
                    visit_block(nested)
            handlers = getattr(stmt, "handlers", None)
            if isinstance(handlers, list):
                for handler in handlers:
                    if isinstance(getattr(handler, "body", None), list):
                        visit_block(handler.body)

    visit_block(node.body)
    return sorted(stmts, key=lambda item: (item.lineno, getattr(item, "col_offset", 0)))


def _parameter_names(node: ast.FunctionDef | ast.AsyncFunctionDef) -> set[str]:
    params: list[ast.arg] = [
        *node.args.posonlyargs,
        *node.args.args,
        *node.args.kwonlyargs,
    ]
    if node.args.vararg:
        params.append(node.args.vararg)
    if node.args.kwarg:
        params.append(node.args.kwarg)
    return {arg.arg for arg in params if arg.arg not in {"self", "cls"}}


def _python_taint_flow_findings(path: str, tree: ast.Module) -> list[StaticFinding]:
    """Detect intraprocedural Python command-injection and dynamic-SQL flows without false positives."""
    findings: list[StaticFinding] = []
    for function in (
        node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ):
        tainted = _parameter_names(function)
        if not tainted:
            continue
        dynamic_tainted: set[str] = set()
        sql_vars: set[str] = set()
        seen_calls: set[tuple[int, int, str]] = set()

        for stmt in _function_statements(function):
            for guarded_name in _allowlist_guarded_names(stmt):
                tainted.discard(guarded_name)
                dynamic_tainted.discard(guarded_name)
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and stmt.value is not None:
                targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                target_names = [target.id for target in targets if isinstance(target, ast.Name)]
                if target_names:
                    propagates = _is_unsanitized_taint_rhs(stmt.value, tainted)
                    is_dynamic = propagates and _is_dynamic_string_expr(stmt.value)
                    has_sql_kw = bool(_SQL_KEYWORD_RE.search(_string_literals_in(stmt.value)))
                    for name in target_names:
                        if has_sql_kw or (isinstance(stmt.value, ast.Name) and stmt.value.id in sql_vars):
                            sql_vars.add(name)
                        else:
                            sql_vars.discard(name)
                        if propagates:
                            tainted.add(name)
                            if is_dynamic:
                                dynamic_tainted.add(name)
                            elif isinstance(stmt.value, ast.Name) and stmt.value.id in dynamic_tainted:
                                dynamic_tainted.add(name)
                            else:
                                dynamic_tainted.discard(name)
                        else:
                            tainted.discard(name)
                            dynamic_tainted.discard(name)

            # Inspect only expressions directly owned by this statement (not nested
            # compound statement bodies, which are visited in their own iterations).
            if isinstance(stmt, (ast.If, ast.While, ast.For, ast.AsyncFor, ast.With, ast.AsyncWith, ast.Try)):
                expr_roots = []
                if isinstance(stmt, (ast.If, ast.While)):
                    expr_roots.append(stmt.test)
                elif isinstance(stmt, (ast.For, ast.AsyncFor)):
                    expr_roots.append(stmt.iter)
                elif isinstance(stmt, (ast.With, ast.AsyncWith)):
                    expr_roots.extend(item.context_expr for item in stmt.items)
            else:
                expr_roots = [stmt]

            for root_expr in expr_roots:
                for node in ast.walk(root_expr):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and node is not root_expr:
                        continue
                    if not isinstance(node, ast.Call):
                        continue
                    callee = _call_name(node).lower()
                    short_callee = callee.rsplit(".", 1)[-1]
                    end_line = getattr(node, "end_lineno", node.lineno)
                    col = getattr(node, "col_offset", 0)

                    # 1. Shell command injection
                    if callee in _SHELL_COMMAND_SINKS or callee in _DIRECT_SHELL_SINKS:
                        cmd_arg = node.args[0] if node.args else next(
                            (kw.value for kw in node.keywords if kw.arg == "args"), None
                        )
                        shell_true = callee in _DIRECT_SHELL_SINKS or any(
                            kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True
                            for kw in node.keywords
                        )
                        if (
                            shell_true
                            and cmd_arg is not None
                            and not isinstance(cmd_arg, (ast.List, ast.Tuple))
                            and _is_unsanitized_taint_rhs(cmd_arg, tainted)
                        ):
                            detector_id = "python.security.command-injection-shell"
                            call_key = (node.lineno, col, detector_id)
                            if call_key in seen_calls:
                                continue
                            seen_calls.add(call_key)
                            findings.append(
                                StaticFinding(
                                    tool="repolens-core",
                                    rule_id=detector_id,
                                    title="Unsanitized input reaches shell command execution",
                                    description=(
                                        f"Function {function.name!r} passes untrusted input into shell command sink "
                                        f"{callee!r} with shell execution enabled."
                                    ),
                                    severity=Severity.HIGH,
                                    category="security",
                                    evidence=Evidence(
                                        file_path=path,
                                        start_line=node.lineno,
                                        end_line=max(node.lineno, end_line),
                                        context_notes=(
                                            f"function={function.name}; sink={callee}; "
                                            "sink_kind=INPUT_TO_COMMAND; flow_required=true"
                                        ),
                                    ),
                                    mitigation="Pass an explicit argument list without shell=True.",
                                    confidence="HIGH",
                                    source_tool="repolens-core",
                                    detector_id=detector_id,
                                    detector_kind="static_scanner",
                                    raw_details={
                                        "function": function.name,
                                        "sink": callee,
                                        "sink_kind": "INPUT_TO_COMMAND",
                                        "flow_required": True,
                                    },
                                )
                            )

                    # 2. Dynamic SQL injection
                    if callee in _SQL_EXECUTE_NAMES or short_callee in _SQL_EXECUTE_NAMES:
                        query_arg = node.args[0] if node.args else next(
                            (kw.value for kw in node.keywords if kw.arg in {"sql", "query"}), None
                        )
                        is_tainted_dynamic = (
                            query_arg is not None
                            and (
                                (_is_dynamic_string_expr(query_arg) and _is_unsanitized_taint_rhs(query_arg, tainted))
                                or (isinstance(query_arg, ast.Name) and query_arg.id in dynamic_tainted)
                            )
                            and _looks_like_sql_sink(callee, query_arg, sql_vars)
                        )
                        if is_tainted_dynamic:
                            detector_id = "python.security.sql-injection-dynamic"
                            call_key = (node.lineno, col, detector_id)
                            if call_key in seen_calls:
                                continue
                            seen_calls.add(call_key)
                            findings.append(
                                StaticFinding(
                                    tool="repolens-core",
                                    rule_id=detector_id,
                                    title="Dynamic SQL query constructed from untrusted input",
                                    description=(
                                        f"Function {function.name!r} executes a dynamically formatted SQL query "
                                        f"in {callee!r} using untrusted input without parameterization."
                                    ),
                                    severity=Severity.HIGH,
                                    category="security",
                                    evidence=Evidence(
                                        file_path=path,
                                        start_line=node.lineno,
                                        end_line=max(node.lineno, end_line),
                                        context_notes=(
                                            f"function={function.name}; sink={callee}; "
                                            "sink_kind=INPUT_TO_DATABASE; flow_required=true"
                                        ),
                                    ),
                                    mitigation="Use parameterized SQL placeholders instead of formatting input into the query string.",
                                    confidence="HIGH",
                                    source_tool="repolens-core",
                                    detector_id=detector_id,
                                    detector_kind="static_scanner",
                                    raw_details={
                                        "function": function.name,
                                        "sink": callee,
                                        "sink_kind": "INPUT_TO_DATABASE",
                                        "flow_required": True,
                                    },
                                )
                            )
    return findings


def _load_attested_python_ast(
    root: Path,
    rel_path: str,
    *,
    expected_size: int | None,
    expected_sha256: str | None,
    raw_override: bytes | None = None,
) -> ast.Module | None:
    """Read, attest, and parse a single Python module on demand without holding repo-wide ASTs."""
    candidate = (root / rel_path).resolve()
    if raw_override is not None:
        raw = raw_override
        if len(raw) > _MAX_CORE_FILE_BYTES:
            return None
        if candidate.is_relative_to(root) and candidate.is_file():
            try:
                read_cap = min(_MAX_CORE_FILE_BYTES, max(len(raw) * 2, len(raw)))
                with candidate.open("rb") as stream:
                    disk_raw = stream.read(read_cap + 1)
            except OSError:
                return None
            if disk_raw != raw:
                blob_sha = hashlib.sha256(raw).hexdigest()
                if match_attested_bytes(disk_raw, expected_size=len(raw), expected_sha256=blob_sha) is None:
                    return None
        attested_bytes = raw
    else:
        if not candidate.is_relative_to(root) or not candidate.is_file():
            return None
        try:
            with candidate.open("rb") as stream:
                data = stream.read(_MAX_CORE_FILE_BYTES + 1)
        except OSError:
            return None
        if len(data) > _MAX_CORE_FILE_BYTES:
            return None
        attested_bytes = match_attested_bytes(
            data,
            expected_size=expected_size,
            expected_sha256=expected_sha256,
        )
        if attested_bytes is None:
            return None
    try:
        text = attested_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if text.encode("utf-8") != attested_bytes:
        return None
    try:
        return source_tree(text)
    except (SyntaxError, ValueError, RecursionError):
        return None


def analyze_core_repository(
    repo_dir: str,
    manifest: RepositoryManifest,
    *,
    persistent_index=None,
) -> ScannerResult:
    """Analyze bounded, manifest-authorized source/configuration files without execution.

    When ``persistent_index`` is supplied with complete inventory, cross-file module
    resolution and gateway-auth config discovery extend on demand beyond the active
    manifest while keeping AST memory strictly bounded via an LRU cache.
    """
    root = Path(repo_dir).resolve()
    contents: list[tuple[str, str, bool]] = []
    manifest_entries_by_path: dict[str, tuple[int | None, str | None]] = {}
    for entry in sorted(manifest.files, key=lambda item: item.path):
        check_stop_requested()
        norm_path = entry.path.replace("\\", "/")
        if entry.is_binary or entry.skipped_reason or entry.size_bytes > _MAX_CORE_FILE_BYTES:
            continue
        candidate = (root / entry.path).resolve()
        if not candidate.is_relative_to(root) or not candidate.is_file():
            continue
        try:
            with candidate.open("rb") as stream:
                data = stream.read(_MAX_CORE_FILE_BYTES + 1)
        except OSError:
            continue
        if len(data) > _MAX_CORE_FILE_BYTES:
            continue
        attested_bytes = match_attested_bytes(
            data,
            expected_size=entry.size_bytes,
            expected_sha256=entry.content_sha256,
        )
        effective_bytes = attested_bytes if attested_bytes is not None else data
        text = effective_bytes.decode("utf-8", errors="ignore")
        source_is_attested = (
            candidate.suffix.lower() == ".py"
            and attested_bytes is not None
            and text.encode("utf-8") == attested_bytes
        )
        if source_is_attested:
            manifest_entries_by_path[norm_path] = (entry.size_bytes, entry.content_sha256)
        contents.append((norm_path, text, bool(source_is_attested)))

    config_text = "\n".join(
        text for path, text, _ in contents if Path(path).suffix.lower() in _CONFIG_SUFFIXES
    )
    gateway_auth_visible = bool(_GATEWAY_AUTH_RE.search(config_text))
    manifest_truncated = bool(manifest.analysis_scope and manifest.analysis_scope.truncated)

    # Demand-driven config discovery outside a truncated active manifest
    if not gateway_auth_visible and manifest_truncated and persistent_index is not None:
        try:
            from app.indexing.facts import search_postings

            hits = search_postings(
                persistent_index,
                "konghq forwardauth oauth2-proxy auth-url",
                limit=8,
                examined_limit=64,
            )
            checked_paths: set[str] = set()
            for chunk_ref, _ in hits:
                chunk = persistent_index.load_chunk(chunk_ref)
                if chunk is None or chunk.file_path in checked_paths:
                    continue
                checked_paths.add(chunk.file_path)
                if Path(chunk.file_path).suffix.lower() not in _CONFIG_SUFFIXES:
                    continue
                if _GATEWAY_AUTH_RE.search(chunk.content or ""):
                    gateway_auth_visible = True
                    break
        except Exception:
            pass

    # Cross-file resolution: sound whenever full path visibility exists (untruncated manifest
    # OR complete PersistentIndex inventory). Uses bounded LRU AST loading so >128 modules
    # and cross-manifest targets resolve without unbounded memory.
    index_complete = bool(
        persistent_index is not None
        and getattr(persistent_index, "stats", {}).get("inventory_complete") is True
        and persistent_index.repository_url == manifest.repository_url
        and persistent_index.commit_sha == (manifest.commit_sha or manifest.commit_hash)
    )
    cross_file_known_paths: set[str] | None = None
    indexed_py_blobs: dict[str, tuple[str, int]] = {}
    if not manifest_truncated:
        cross_file_known_paths = {entry.path.replace("\\", "/") for entry in manifest.files}
    elif index_complete:
        cross_file_known_paths = set()
        try:
            for idx_entry in persistent_index.iter_files():
                check_stop_requested()
                norm = idx_entry.path.replace("\\", "/")
                cross_file_known_paths.add(norm)
                if (
                    idx_entry.projection_id
                    and norm.endswith(".py")
                    and norm not in manifest_entries_by_path
                    and idx_entry.size_bytes <= _MAX_CORE_FILE_BYTES
                ):
                    indexed_py_blobs[norm] = (idx_entry.object_id, idx_entry.size_bytes)
        except Exception:
            cross_file_known_paths = None

    findings: list[StaticFinding] = []
    attested_py_paths: list[str] = []
    seed_trees: dict[str, ast.Module] = {}
    stdlib_asyncio = bool(cross_file_known_paths) and asyncio_import_available(cross_file_known_paths)
    _JS_EXT_TO_LANG = {".js": "javascript", ".jsx": "tsx", ".mjs": "javascript", ".cjs": "javascript", ".ts": "typescript", ".tsx": "tsx"}
    for path, text, source_is_attested in contents:
        check_stop_requested()
        suffix = Path(path).suffix.lower()
        is_test_file = bool(_NON_PROD_CONFIG_RE.search(path))
        if suffix == ".py":
            try:
                tree = source_tree(text)
            except (SyntaxError, ValueError, RecursionError):
                tree = None
            if tree is not None:
                findings.extend(_authorization_header_findings(path, text, tree, gateway_auth_visible=gateway_auth_visible))
                findings.extend(_python_taint_flow_findings(path, tree))
                if source_is_attested:
                    findings.extend(python_correctness_findings(path, tree, stdlib_asyncio=stdlib_asyncio))
                    attested_py_paths.append(path)
                    if len(seed_trees) < _CROSS_FILE_LRU_CAPACITY:
                        seed_trees[path] = tree
        elif suffix in _JS_EXT_TO_LANG and source_is_attested and not is_test_file:
            js_lang = _JS_EXT_TO_LANG[suffix]
            raw_bytes = text.encode("utf-8", errors="replace")
            for jd in javascript_semantic_defects(js_lang, raw_bytes, file_path=path):
                detector_id = f"javascript.semantic.{jd.code.lower()}"
                findings.append(
                    StaticFinding(
                        tool="repolens-core",
                        rule_id=detector_id,
                        title=(
                            f"{jd.code.replace('_', ' ').title()}"
                            + (f" ({jd.function})" if jd.function else "")
                        ),
                        description=jd.condition,
                        severity=Severity.HIGH if jd.stale_recovery_flag or jd.code in {"FINALLY_EXCEPTION_MASKING", "ASYNC_PROMISE_EXECUTOR"} else Severity.MEDIUM,
                        category="correctness",
                        evidence=Evidence(
                            file_path=path,
                            start_line=jd.line,
                            end_line=jd.line,
                            context_notes=jd.violated_invariant,
                        ),
                        mitigation=jd.violated_invariant,
                        confidence="HIGH",
                        source_tool="repolens-core",
                        detector_id=detector_id,
                        detector_kind="static_scanner",
                        raw_details={
                            "defect_code": jd.code,
                            "root_cause_line": jd.root_cause_line,
                            "function": jd.function,
                            "stale_recovery_flag": jd.stale_recovery_flag,
                            "trigger_witness": jd.trigger_witness,
                        },
                    )
                )
        findings.extend(_hardcoded_credential_findings(path, text))

    # Run Python resource double-close (intra- AND cross-module FD producer tracking!),
    # finally exception-masking, and stale recovery flag detection over all parsed seed modules!
    if seed_trees:
        fd_producers = _find_fd_producer_functions(seed_trees)
        for py_path, py_tree in seed_trees.items():
            if _NON_PROD_CONFIG_RE.search(py_path):
                continue
            for defect in detect_python_resource_and_finally_defects(
                py_path, py_tree, workspace_modules=seed_trees, fd_producers=fd_producers,
            ):
                detector_id = f"python.semantic.{defect.code.lower()}"
                findings.append(
                    StaticFinding(
                        tool="repolens-core",
                        rule_id=detector_id,
                        title=f"{defect.code.replace('_', ' ').title()}: {defect.failure_function}",
                        description=defect.condition,
                        severity=Severity.HIGH,
                        category="correctness",
                        evidence=Evidence(
                            file_path=py_path,
                            start_line=defect.failure_line,
                            end_line=defect.failure_line,
                            context_notes=defect.violated_invariant,
                        ),
                        mitigation=defect.violated_invariant,
                        confidence="HIGH",
                        source_tool="repolens-core",
                        detector_id=detector_id,
                        detector_kind="static_scanner",
                        raw_details={
                            "defect_code": defect.code,
                            "root_cause_line": defect.root_cause_line,
                            "function": defect.failure_function,
                            "trigger_witness": defect.trigger_witness,
                        },
                    )
                )

    if cross_file_known_paths is not None and len(cross_file_known_paths) > 1 and attested_py_paths:
        def _demand_load_module(rel_path: str) -> ast.Module | None:
            check_stop_requested()
            if rel_path in manifest_entries_by_path:
                exp_size, exp_sha = manifest_entries_by_path[rel_path]
                return _load_attested_python_ast(
                    root, rel_path, expected_size=exp_size, expected_sha256=exp_sha,
                )
            blob_info = indexed_py_blobs.get(rel_path)
            if blob_info is not None and persistent_index is not None:
                oid, exp_size = blob_info
                try:
                    raw = persistent_index.inventory.read_object(oid, kind="blob", max_bytes=_MAX_CORE_FILE_BYTES)
                except Exception:
                    return None
                if len(raw) != exp_size:
                    return None
                return _load_attested_python_ast(
                    root, rel_path, expected_size=exp_size, expected_sha256=None, raw_override=raw,
                )
            return None

        findings.extend(
            cross_file_coroutine_findings(
                seed_trees,
                cross_file_known_paths,
                module_loader=_demand_load_module,
                caller_paths=attested_py_paths,
                max_loaded_modules=_CROSS_FILE_LRU_CAPACITY,
                include_documented_calls=True,
            )
        )
    deduplicated = {
        (finding.detector_id, finding.evidence.file_path, finding.evidence.start_line): finding
        for finding in findings
    }
    return ScannerResult(
        tool="repolens-core",
        status=ToolStatus.COMPLETED,
        findings=[deduplicated[key] for key in sorted(deduplicated)],
    )


def build_scan_causal_intelligence(
    repo_dir: str,
    manifest: RepositoryManifest,
    *,
    max_files: int = 96,
    max_seconds: float = 15.0,
    tenant_id: str | None = None,
    enabled_engines: set[str] | frozenset[str] | None = None,
) -> dict[str, Any]:
    """Run all qualified deterministic compositional, invariant, contract, cross-language,
    domain-contract, and interprocedural semantic-flow engines during normal repository scans.

    Hardened guarantees:
    - Dependency-aware scheduling pulls cross-module & cross-language partners together.
    - Fair per-engine time-budget allocation prevents early engines from starving later ones.
    - Explicit per-engine lifecycle status (`NOT_APPLICABLE`, `NOT_SCHEDULED`, `RUNNING`,
      `COMPLETED`, `PARTIAL`, `UNSUPPORTED`, `FAILED`, `CANCELLED`, `BUDGET_EXHAUSTED`)
      never masks exceptions as `0` findings.
    - Every proof, conclusion, and security flow passes fail-closed `admit_causal_conclusion`
      bound to actual acquired source bytes, content digests, repository, and tenant identity.
    - Reports real semantic coverage denominators distinguishing scan completion from
      semantic completeness.
    """
    from app.agent_runtime.causal_root_cause import analyze_workspace_causality
    from app.agent_runtime.cross_language_contracts import analyze_cross_language_contracts
    from app.agent_runtime.deepresolve_contracts import attested_contract_analysis
    from app.agent_runtime.deepresolve_invariants import discover_invariant_defects
    from app.agent_runtime.domain_contracts import (
        analyze_fallback_and_enum_contracts,
        detect_silent_invalid_input_drops,
        detect_unit_representation_mismatches,
    )
    from app.agent_runtime.external_contract_intelligence import analyze_external_contracts
    from app.agent_runtime.evidence_authority import admit_causal_conclusion
    from app.agent_runtime.repo_screener import FileScreenSummary, link_screen_partners, screen_source_bytes
    from app.security.redaction import redact_secrets
    from app.semantics import FlowLimits, analyze_security_flows, build_semantic_program
    from app.services.source_review import SourceReference

    started_all = time.monotonic()
    deadline = started_all + max_seconds
    root = Path(repo_dir).resolve()
    revision = (manifest.commit_sha or manifest.commit_hash or ("0" * 40))[:40]
    repo_url = manifest.repository_url
    _JS_EXT = {".js": "javascript", ".jsx": "tsx", ".mjs": "javascript", ".cjs": "javascript", ".ts": "typescript", ".tsx": "tsx"}

    _ALL_ENGINES = (
        "ATTESTED_CONTRACT_ENGINE",
        "INVARIANT_DISCOVERY_ENGINE",
        "COMPOSITIONAL_CAUSAL_ENGINE",
        "JS_TS_COMPOSITIONAL_ENGINE",
        "CROSS_LANGUAGE_CONTRACT_ENGINE",
        "DOMAIN_CONTRACT_ENGINE",
        "EXTERNAL_CONTRACT_ENGINE",
        "SEMANTIC_SECURITY_FLOW_ENGINE",
    )
    active_engine_set = set(_ALL_ENGINES) if enabled_engines is None else set(enabled_engines)

    # 1. O(N) screening + dependency-aware partner pairing across eligible files
    eligible_source_files = 0
    unsupported_files = 0
    failed_files = 0
    screen_deadline = started_all + min(max_seconds * 0.25, 4.0)
    raw_by_path: dict[str, tuple[str, bytes, SourceReference]] = {}
    summaries: list[FileScreenSummary] = []

    for entry in sorted(manifest.files, key=lambda item: item.path):
        check_stop_requested()
        if entry.is_binary or entry.skipped_reason:
            continue
        norm_path = entry.path.replace("\\", "/")
        suffix = Path(norm_path).suffix.lower()
        lang = "python" if suffix == ".py" else _JS_EXT.get(suffix)
        if lang is None:
            unsupported_files += 1
            continue
        eligible_source_files += 1
        if entry.size_bytes <= 0 or entry.size_bytes > 192 * 1024:
            unsupported_files += 1
            continue
        if time.monotonic() >= screen_deadline:
            continue
        candidate = (root / entry.path).resolve()
        if not candidate.is_relative_to(root) or not candidate.is_file():
            failed_files += 1
            continue
        try:
            raw = candidate.read_bytes()
        except OSError:
            failed_files += 1
            continue
        if len(raw) > 192 * 1024:
            unsupported_files += 1
            continue
        blob = hashlib.sha1(b"blob " + str(len(raw)).encode() + b"\0" + raw).hexdigest()
        sha256 = hashlib.sha256(raw).hexdigest()
        line_count = max(1, len(raw.decode("utf-8", errors="replace").splitlines()))
        sref = SourceReference(
            path=norm_path,
            language=lang,
            start=1,
            end=line_count,
            blob=blob,
            sha256=sha256,
            projection="scan-causal-intelligence",
        )
        summaries.append(screen_source_bytes(norm_path, lang, blob, raw))
        raw_by_path[norm_path] = (lang, raw, sref)

    ranked_summaries, cross_partners = link_screen_partners(summaries)

    # Dependency-aware selection: pick highest-risk files AND co-schedule their
    # direct cross-module / cross-language partners before lower-priority files!
    selected_paths: list[str] = []
    selected_set: set[str] = set()
    for summ in ranked_summaries:
        if len(selected_paths) >= max_files:
            break
        if summ.path not in selected_set and summ.path in raw_by_path:
            selected_set.add(summ.path)
            selected_paths.append(summ.path)
        for partner in sorted(cross_partners.get(summ.path, ())):
            if len(selected_paths) >= max_files:
                break
            if partner not in selected_set and partner in raw_by_path:
                selected_set.add(partner)
                selected_paths.append(partner)

    py_modules: dict[str, ast.Module] = {}
    py_sources_meta: dict[str, tuple[SourceReference, bytes]] = {}
    js_sources: dict[str, tuple[str, bytes]] = {}
    js_refs: dict[str, SourceReference] = {}
    parsed_files = 0

    for norm_path in selected_paths:
        lang, raw, sref = raw_by_path[norm_path]
        if lang == "python":
            try:
                py_modules[norm_path] = ast.parse(raw.decode("utf-8"))
                py_sources_meta[norm_path] = (sref, raw)
                parsed_files += 1
            except (SyntaxError, UnicodeDecodeError, RecursionError):
                failed_files += 1
                continue
        else:
            js_sources[norm_path] = (lang, raw)
            js_refs[norm_path] = sref
            parsed_files += 1

    known_paths = set(py_sources_meta.keys()) | set(js_refs.keys())
    engines_executed: dict[str, int] = {}
    engine_timings_ms: dict[str, float] = {}
    engine_statuses: dict[str, dict[str, Any]] = {}
    admitted_conclusions: list[dict[str, Any]] = []
    verified_contract_proofs: list[dict[str, Any]] = []
    disprovals_list: list[dict[str, Any]] = []
    disproved_sites: set[tuple[str, str, int]] = set()
    semantic_flows: list[dict[str, Any]] = []
    limitations: list[str] = ["BOUNDED_SCAN_CAUSAL_INTELLIGENCE"]
    seen_conclusions: set[tuple[str, str, int]] = set()
    verified_files_set: set[str] = set()
    deeply_analyzed_files_set: set[str] = set()

    if eligible_source_files > len(selected_paths):
        limitations.append(f"SCAN_CAUSAL_FILE_BUDGET_CAPPED:{len(selected_paths)}/{eligible_source_files}")

    def _record_engine(
        name: str,
        *,
        status: str,
        observations: int,
        files_attempted: int,
        files_completed: int,
        duration_ms: float,
        error: str | None = None,
    ) -> None:
        engine_statuses[name] = {
            "status": status,
            "observations": observations,
            "files_attempted": files_attempted,
            "files_completed": files_completed,
            "duration_ms": round(duration_ms, 2),
            "error": error,
        }
        if status in {"COMPLETED", "PARTIAL"}:
            engines_executed[name] = observations
        engine_timings_ms[name] = round(duration_ms, 2)
        if status == "FAILED":
            limitations.append(f"ENGINE_FAILED:{name}")
        elif status == "BUDGET_EXHAUSTED":
            limitations.append(f"ENGINE_BUDGET_EXHAUSTED:{name}")

    # Fair per-engine time allocation (unused time rolls over to later engines!)
    def _engine_deadline(remaining_engines: int, min_share: float = 0.8) -> float:
        now = time.monotonic()
        rem = max(0.0, deadline - now)
        if rem <= 0.0:
            return now
        share = max(min_share, rem / max(1, remaining_engines))
        return min(deadline, now + share)

    # Build workspace_sources map for independent proof_checker re-execution & dependency digest checks
    workspace_sources: dict[str, bytes] = {p: meta[1] for p, meta in py_sources_meta.items()}
    for jp, (_jtxt, jraw) in js_sources.items():
        workspace_sources[jp] = jraw

    def _is_non_prod_finding_path(fpath: str) -> bool:
        if _NON_PROD_CONFIG_RE.search(fpath):
            return True
        if re.search(r"(?:^|/)dummyserver(?:/|$)", fpath, re.I):
            return True
        leaf = fpath.rsplit("/", 1)[-1].lower()
        return leaf.startswith("test_") or leaf.endswith("_test.py")

    def _admit_explanations(exps: list[Any], engine_name: str) -> int:
        from app.agent_runtime.hypothesis_eliminator import evaluate_general_competing_hypotheses
        from app.agent_runtime.witness_synthesizer import synthesize_and_check_witness

        count = 0
        for exp in exps:
            fpath = str(exp.failure_location.get("path") or "")
            if exp.defect_code != "TEST_SPEC_IMPLEMENTATION_CONTRADICTION" and _is_non_prod_finding_path(fpath):
                continue
            fline = int(exp.failure_location.get("line") or 1)
            rpath = str(exp.root_cause.get("path") or fpath)
            rline = int(exp.root_cause.get("line") or fline)
            if fpath in py_sources_meta:
                sref, raw_src = py_sources_meta[fpath]
            elif fpath in js_refs and fpath in js_sources:
                sref, raw_src = js_refs[fpath], js_sources[fpath][1]
            else:
                continue
            if not (1 <= fline <= sref.end):
                continue
            key = (exp.defect_code, fpath, fline)
            if key in seen_conclusions or key in disproved_sites:
                continue
            sym = str(exp.failure_location.get("function") or exp.root_cause.get("function") or fpath)
            cf = exp.root_cause.get("counterfactual") if isinstance(exp.root_cause, dict) else {}
            cf_base = cf.get("baseline_failed") if isinstance(cf, dict) and "baseline_failed" in cf else True
            assumptions = list(exp.uncertainty_resolution_plan or ()) or ["Bounded scan-time compositional scope."]

            # Attempt bounded synthesis + INDEPENDENT proof_checker verification of a concrete witness!
            verified_witness, conf_gap = synthesize_and_check_witness(
                exp=exp,
                path=fpath,
                start_line=fline,
                symbol=sym,
                revision=revision,
                sha256=sref.sha256,
                source_bytes=raw_src,
                workspace_sources=workspace_sources,
            )
            if verified_witness is not None:
                cf_tier = "SOURCE_BOUND_REPLAY"
                cf_rep = True
            else:
                # Never allow un-reverified abstract models to claim SOURCE_BOUND_REPLAY!
                orig_tier = str(cf.get("verification_tier") or "OPERATIONAL_MODEL_ORACLE") if isinstance(cf, dict) else "STATIC_STRUCTURAL_OBSERVATION"
                cf_tier = "OPERATIONAL_MODEL_ORACLE" if orig_tier == "SOURCE_BOUND_REPLAY" else orig_tier
                cf_rep = False

            dep_paths = sorted({
                str(step.get("path"))
                for step in (exp.propagation_chain or ())
                if isinstance(step, dict) and isinstance(step.get("path"), str) and step.get("path")
            })
            dec = admit_causal_conclusion(
                code=exp.defect_code,
                revision=revision,
                expected_revision=revision,
                path=fpath,
                start_line=fline,
                end_line=fline,
                symbol=sym,
                blob=sref.blob,
                sha256=sref.sha256,
                source_bytes=raw_src,
                workspace_sources=workspace_sources,
                repository_url=repo_url,
                expected_repository_url=repo_url,
                tenant_id=tenant_id,
                expected_tenant_id=tenant_id,
                dependency_bindings=dep_paths or None,
                known_paths=known_paths,
                semantic_outcome="INVARIANT_VIOLATED" if cf_rep else "ABSTRACT_VIOLATED",
                behavioral_obligation=exp.violated_invariant or exp.observable_symptom,
                triggering_state=exp.triggering_condition or exp.observable_symptom,
                baseline_failed=bool(cf_base),
                verification_tier=cf_tier,
                replay_executed=cf_rep,
                replay_witness=verified_witness,
                claimed_state="CONDITIONAL",
                disproved_sites=disproved_sites,
                remaining_assumptions=assumptions,
            )
            if not dec.admitted:
                continue
            seen_conclusions.add(key)
            count += 1
            if dec.proof_verified:
                verified_files_set.add(fpath)
            exp_dict = exp.to_dict()
            if not exp_dict.get("hypothesis_elimination"):
                exp_dict["hypothesis_elimination"] = evaluate_general_competing_hypotheses(
                    defect_code=exp.defect_code,
                    root_cause=exp.root_cause if isinstance(exp.root_cause, dict) else {},
                    failure_location=exp.failure_location if isinstance(exp.failure_location, dict) else {},
                    triggering_condition=exp.triggering_condition,
                    violated_invariant=exp.violated_invariant,
                    contract_authority=exp.contract_authority,
                    modules=py_modules,
                ).to_dict()
            admitted_conclusions.append({
                "code": exp.defect_code,
                "path": fpath,
                "line": fline,
                "root_cause_path": rpath,
                "root_cause_line": rline,
                "function": str(exp.failure_location.get("function") or ""),
                "root_cause_function": str(exp.root_cause.get("function") or ""),
                "state": "CONDITIONAL",
                "evidence_class": dec.evidence_class.value,
                "proof_verified": dec.proof_verified,
                "confirmation_scope": dec.confirmation_scope,
                "confirmation_gap": conf_gap,
                "contract_authority": exp.contract_authority,
                "symptom": redact_secrets(exp.observable_symptom)[:400],
                "violated_invariant": redact_secrets(exp.violated_invariant)[:400],
                "causal_explanation": exp_dict,
                "engine": engine_name,
                "content_verified": dec.content_verified,
                "symbol_verified": dec.symbol_verified,
            })
        return count

    prod_py_items = [(p, meta) for p, meta in py_sources_meta.items() if not _NON_PROD_CONFIG_RE.search(p)]

    # 2. ATTESTED_CONTRACT_ENGINE (deepresolve_contracts) — now gated through admit_causal_conclusion!
    eng_name = "ATTESTED_CONTRACT_ENGINE"
    if eng_name not in active_engine_set:
        _record_engine(eng_name, status="NOT_SCHEDULED", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    elif not prod_py_items:
        _record_engine(eng_name, status="NOT_APPLICABLE", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    else:
        t0 = time.monotonic()
        eng_dl = _engine_deadline(6)
        contract_obs = 0
        attempted = 0
        completed = 0
        status = "COMPLETED"
        err_msg = None
        try:
            for path, (sref, raw) in prod_py_items:
                check_stop_requested()
                if time.monotonic() >= eng_dl:
                    status = "PARTIAL" if completed > 0 else "BUDGET_EXHAUSTED"
                    break
                attempted += 1
                proofs, disps = attested_contract_analysis(raw, sref, revision)
                completed += 1
                deeply_analyzed_files_set.add(path)
                for d in disps:
                    disproved_sites.add((d.code, path, d.line))
                    disprovals_list.append({
                        "code": d.code,
                        "path": path,
                        "line": d.line,
                        "function": d.function,
                        "assumption": d.assumption,
                    })
                for p in proofs:
                    cert_payload = {
                        **(p.certificate if isinstance(p.certificate, dict) else {"explanation": str(p.certificate)}),
                        "kind": (p.certificate or {}).get("kind") if isinstance(p.certificate, dict) else "ATTESTED_CONTRACT_PROOF",
                        "revision": revision,
                        "path": path,
                        "sha256": sref.sha256,
                        "blob": sref.blob,
                    }
                    if not cert_payload.get("kind"):
                        cert_payload["kind"] = "ATTESTED_CONTRACT_PROOF"
                    dec = admit_causal_conclusion(
                        code=p.code,
                        revision=revision,
                        expected_revision=revision,
                        path=path,
                        start_line=p.line,
                        end_line=p.line,
                        symbol=p.function or path,
                        blob=sref.blob,
                        sha256=sref.sha256,
                        source_bytes=raw,
                        repository_url=repo_url,
                        expected_repository_url=repo_url,
                        tenant_id=tenant_id,
                        expected_tenant_id=tenant_id,
                        semantic_outcome="CONTRACT_VIOLATED",
                        behavioral_obligation=p.condition,
                        triggering_state=cert_payload,
                        baseline_failed=True,
                        verification_tier="STATIC_STRUCTURAL_OBSERVATION",
                        replay_executed=False,
                        proof_certificate=cert_payload,
                        claimed_evidence_class="SCOPED_MATHEMATICAL_PROOF",
                        claimed_state="VERIFIED_STATIC_DEFECT",
                        has_scoped_proof=True,
                        disproved_sites=disproved_sites,
                        remaining_assumptions=("Attested closed-world Python AST contract proof over pinned snapshot.",),
                    )
                    if not dec.admitted:
                        continue
                    contract_obs += 1
                    verified_files_set.add(path)
                    from app.agent_runtime.causal_root_cause import _extract_operation_at_line
                    from app.agent_runtime.hypothesis_eliminator import evaluate_general_competing_hypotheses

                    p_op = _extract_operation_at_line(py_modules.get(path), p.line) or p.function
                    p_rc = {"path": path, "function": p.function, "line": p.line, "operation": p_op}
                    p_fl = {"path": path, "function": p.function, "line": p.line, "operation": p_op}
                    p_elim = evaluate_general_competing_hypotheses(
                        defect_code=p.code,
                        root_cause=p_rc,
                        failure_location=p_fl,
                        triggering_condition=cert_payload,
                        violated_invariant=p.condition,
                        contract_authority="PROVEN_REQUIREMENT",
                        modules=py_modules,
                    ).to_dict()
                    p_chain = [
                        {"role": "ORIGIN", "path": path, "function": p.function, "line": p.line, "fact": f"`{p_op}` evaluates invalid domain/contract argument"},
                        {"role": "FAILURE_SITE", "path": path, "function": p.function, "line": p.line, "fact": redact_secrets(p.condition)[:200]},
                    ]
                    verified_contract_proofs.append({
                        "code": p.code,
                        "path": path,
                        "line": p.line,
                        "function": p.function,
                        "root_cause_operation": p_op,
                        "condition": redact_secrets(p.condition),
                        "evidence_class": dec.evidence_class.value,
                        "content_verified": dec.content_verified,
                        "symbol_verified": dec.symbol_verified,
                        "certificate": cert_payload,
                        "propagation_chain": p_chain,
                        "hypothesis_elimination": p_elim,
                    })
                    key_c = (p.code, path, p.line)
                    if key_c not in seen_conclusions:
                        seen_conclusions.add(key_c)
                        admitted_conclusions.append({
                            "code": p.code,
                            "path": path,
                            "line": p.line,
                            "root_cause_path": path,
                            "root_cause_line": p.line,
                            "function": p.function,
                            "root_cause_function": p.function,
                            "state": "VERIFIED_STATIC_DEFECT",
                            "evidence_class": dec.evidence_class.value,
                            "proof_verified": dec.proof_verified,
                            "confirmation_scope": dec.confirmation_scope,
                            "confirmation_gap": None,
                            "symptom": redact_secrets(p.condition),
                            "violated_invariant": redact_secrets(p.condition),
                            "causal_explanation": {
                                "defect_code": p.code,
                                "observable_symptom": redact_secrets(p.condition),
                                "failure_location": p_fl,
                                "triggering_condition": cert_payload,
                                "propagation_chain": p_chain,
                                "root_cause": p_rc,
                                "hypothesis_elimination": p_elim,
                            },
                            "engine": eng_name,
                            "content_verified": dec.content_verified,
                            "symbol_verified": dec.symbol_verified,
                        })
        except Exception as exc:
            if type(exc).__name__ in {"CancelledError", "ExecutionStopRequested"}:
                _record_engine(eng_name, status="CANCELLED", observations=contract_obs, files_attempted=attempted, files_completed=completed, duration_ms=(time.monotonic() - t0) * 1000)
                raise
            status = "FAILED"
            err_msg = type(exc).__name__
        _record_engine(eng_name, status=status, observations=contract_obs, files_attempted=attempted, files_completed=completed, duration_ms=(time.monotonic() - t0) * 1000, error=err_msg)

    # 3. INVARIANT_DISCOVERY_ENGINE (deepresolve_invariants)
    eng_name = "INVARIANT_DISCOVERY_ENGINE"
    if eng_name not in active_engine_set:
        _record_engine(eng_name, status="NOT_SCHEDULED", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    elif not prod_py_items:
        _record_engine(eng_name, status="NOT_APPLICABLE", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    else:
        t0 = time.monotonic()
        eng_dl = _engine_deadline(5)
        inv_obs = 0
        attempted = 0
        completed = 0
        status = "COMPLETED"
        err_msg = None
        try:
            for path, (sref, raw) in prod_py_items:
                check_stop_requested()
                if time.monotonic() >= eng_dl:
                    status = "PARTIAL" if completed > 0 else "BUDGET_EXHAUSTED"
                    break
                attempted += 1
                invs = discover_invariant_defects(raw, sref, revision)
                completed += 1
                deeply_analyzed_files_set.add(path)
                for inv in invs:
                    key = (inv.code, path, inv.line)
                    if key in seen_conclusions or key in disproved_sites:
                        continue
                    from types import SimpleNamespace
                    from app.agent_runtime.causal_root_cause import _extract_operation_at_line
                    from app.agent_runtime.hypothesis_eliminator import evaluate_general_competing_hypotheses
                    from app.agent_runtime.witness_synthesizer import synthesize_and_check_witness

                    inv_mod = py_modules.get(path)
                    inv_op = _extract_operation_at_line(inv_mod, inv.line) or inv.function
                    inv_rc_line = int((inv.certificate or {}).get("default_line") or inv.line) if isinstance(inv.certificate, dict) else inv.line
                    inv_rc_op = _extract_operation_at_line(inv_mod, inv_rc_line) or inv_op
                    chain_steps = (
                        [
                            {"role": "ORIGIN", "path": path, "function": inv.function, "line": inv_rc_line, "fact": f"binds mutable default or guard (`{inv_rc_op}`)"},
                            {"role": "FAILURE_SITE", "path": path, "function": inv.function, "line": inv.line, "fact": redact_secrets(inv.condition)[:200]},
                        ]
                        if inv_rc_line != inv.line
                        else [
                            {"role": "ORIGIN", "path": path, "function": inv.function, "line": inv.line, "fact": f"`{inv_op}` establishes contradiction / invariant violation"},
                            {"role": "FAILURE_SITE", "path": path, "function": inv.function, "line": inv.line + 1 if inv.line + 1 <= sref.end else inv.line, "fact": redact_secrets(inv.condition)[:200]},
                        ]
                    )

                    # Attempt genuine mathematical UNSAT verification (for CONTRADICTORY_BRANCH_GUARD)
                    # OR 2-call concrete replay verification (for MUTABLE_DEFAULT_STATE_LEAK).
                    # NEVER weakens proof gates: if unprovable, fails closed to CONDITIONAL.
                    inv_cert: dict[str, Any] | None = None
                    inv_witness: dict[str, Any] | None = None
                    inv_gap: str | None = None
                    dec = None

                    if inv.code == "CONTRADICTORY_BRANCH_GUARD" and inv_mod is not None:
                        conj_exprs: list[str] = []
                        for n in ast.walk(inv_mod):
                            if getattr(n, "lineno", None) == inv.line and isinstance(n, ast.If):
                                items = n.test.values if isinstance(n.test, ast.BoolOp) and isinstance(n.test.op, ast.And) else [n.test]
                                for it in items:
                                    conj_exprs.append(ast.unparse(it))
                                break
                        if len(conj_exprs) >= 2:
                            cand_cert = {
                                **(inv.certificate if isinstance(inv.certificate, dict) else {}),
                                "kind": "ARITHMETIC_CONTRADICTION",
                                "revision": revision,
                                "path": path,
                                "sha256": sref.sha256,
                                "blob": sref.blob,
                                "solver_status": "UNSAT",
                                "domain": "Q",
                                "constraints": conj_exprs,
                                "universal_scope": True,
                                "verified_domain": f"all inputs to `{inv.function}` evaluating `{inv_rc_op}`",
                            }
                            probe_dec = admit_causal_conclusion(
                                code=inv.code,
                                revision=revision,
                                expected_revision=revision,
                                path=path,
                                start_line=inv.line,
                                end_line=inv.line,
                                symbol=inv.function or path,
                                blob=sref.blob,
                                sha256=sref.sha256,
                                source_bytes=raw,
                                repository_url=repo_url,
                                expected_repository_url=repo_url,
                                tenant_id=tenant_id,
                                expected_tenant_id=tenant_id,
                                semantic_outcome="CONTRACT_VIOLATED",
                                behavioral_obligation=inv.condition,
                                triggering_state=cand_cert,
                                baseline_failed=True,
                                verification_tier="STATIC_STRUCTURAL_OBSERVATION",
                                replay_executed=False,
                                proof_certificate=cand_cert,
                                claimed_evidence_class="SCOPED_MATHEMATICAL_PROOF",
                                claimed_state="VERIFIED_STATIC_DEFECT",
                                has_scoped_proof=True,
                                universal_proof_claimed=True,
                                disproved_sites=disproved_sites,
                                remaining_assumptions=("Affine unsatisfiability verified independently over Q for the branch guard.",),
                            )
                            if probe_dec.admitted and probe_dec.proof_verified:
                                dec = probe_dec
                                inv_cert = cand_cert

                    if dec is None and inv.code == "MUTABLE_DEFAULT_STATE_LEAK":
                        exp_proxy = SimpleNamespace(
                            defect_code=inv.code,
                            propagation_chain=chain_steps,
                            triggering_condition=inv.certificate,
                            root_cause={"path": path, "function": inv.function, "line": inv_rc_line, "operation": inv_rc_op},
                            failure_location={"path": path, "function": inv.function, "line": inv.line, "operation": inv_op},
                            violated_invariant=inv.condition,
                            observable_symptom=inv.condition,
                        )
                        w_ok, inv_gap = synthesize_and_check_witness(
                            exp=exp_proxy,
                            path=path,
                            start_line=inv.line,
                            symbol=inv.function or path,
                            revision=revision,
                            sha256=sref.sha256,
                            source_bytes=raw,
                            workspace_sources=workspace_sources,
                        )
                        if w_ok is not None:
                            probe_dec = admit_causal_conclusion(
                                code=inv.code,
                                revision=revision,
                                expected_revision=revision,
                                path=path,
                                start_line=inv.line,
                                end_line=inv.line,
                                symbol=inv.function or path,
                                blob=sref.blob,
                                sha256=sref.sha256,
                                source_bytes=raw,
                                workspace_sources=workspace_sources,
                                repository_url=repo_url,
                                expected_repository_url=repo_url,
                                tenant_id=tenant_id,
                                expected_tenant_id=tenant_id,
                                semantic_outcome="INVARIANT_VIOLATED",
                                behavioral_obligation=inv.condition,
                                triggering_state=w_ok,
                                baseline_failed=True,
                                verification_tier="SOURCE_BOUND_REPLAY",
                                replay_executed=True,
                                replay_witness=w_ok,
                                claimed_state="CONDITIONAL",
                                disproved_sites=disproved_sites,
                                remaining_assumptions=("Repeated invocation aliasing of mutable parameter default verified in isolated SafeASTExecutor.",),
                            )
                            if probe_dec.admitted and probe_dec.proof_verified:
                                dec = probe_dec
                                inv_witness = w_ok
                                inv_gap = None

                    if dec is None:
                        dec = admit_causal_conclusion(
                            code=inv.code,
                            revision=revision,
                            expected_revision=revision,
                            path=path,
                            start_line=inv.line,
                            end_line=inv.line,
                            symbol=inv.function or path,
                            blob=sref.blob,
                            sha256=sref.sha256,
                            source_bytes=raw,
                            repository_url=repo_url,
                            expected_repository_url=repo_url,
                            tenant_id=tenant_id,
                            expected_tenant_id=tenant_id,
                            semantic_outcome="STATIC_OBSERVED",
                            behavioral_obligation=inv.condition,
                            triggering_state=inv.certificate,
                            baseline_failed=True,
                            verification_tier="STATIC_STRUCTURAL_OBSERVATION",
                            replay_executed=False,
                            claimed_state="CONDITIONAL",
                            disproved_sites=disproved_sites,
                            remaining_assumptions=("Bounded structural invariant analysis over pinned scan source.",),
                        )
                    if not dec.admitted:
                        continue
                    seen_conclusions.add(key)
                    inv_obs += 1
                    if dec.proof_verified:
                        verified_files_set.add(path)
                    inv_rc = {"path": path, "function": inv.function, "line": inv_rc_line, "operation": inv_rc_op}
                    inv_fl = {"path": path, "function": inv.function, "line": inv.line, "operation": inv_op}
                    inv_elim = evaluate_general_competing_hypotheses(
                        defect_code=inv.code,
                        root_cause=inv_rc,
                        failure_location=inv_fl,
                        triggering_condition=inv_cert or inv_witness or inv.certificate,
                        violated_invariant=inv.condition,
                        contract_authority="PROVEN_REQUIREMENT" if dec.proof_verified else "INFERRED_EXPECTATION",
                        modules=py_modules,
                    ).to_dict()
                    admitted_conclusions.append({
                        "code": inv.code,
                        "path": path,
                        "line": inv.line,
                        "root_cause_path": path,
                        "root_cause_line": inv_rc_line,
                        "function": inv.function,
                        "root_cause_function": inv.function,
                        "state": "VERIFIED_STATIC_DEFECT" if (dec.proof_verified and inv_cert is not None) else "CONDITIONAL",
                        "evidence_class": dec.evidence_class.value,
                        "proof_verified": dec.proof_verified,
                        "confirmation_scope": dec.confirmation_scope,
                        "confirmation_gap": inv_gap,
                        "symptom": redact_secrets(inv.condition),
                        "violated_invariant": redact_secrets(inv.condition),
                        "causal_explanation": {
                            "defect_code": inv.code,
                            "observable_symptom": redact_secrets(inv.condition),
                            "failure_location": inv_fl,
                            "triggering_condition": inv_cert or inv_witness or inv.certificate,
                            "propagation_chain": chain_steps,
                            "root_cause": inv_rc,
                            "hypothesis_elimination": inv_elim,
                        },
                        "engine": eng_name,
                        "content_verified": dec.content_verified,
                        "symbol_verified": dec.symbol_verified,
                    })
        except Exception as exc:
            if type(exc).__name__ in {"CancelledError", "ExecutionStopRequested"}:
                _record_engine(eng_name, status="CANCELLED", observations=inv_obs, files_attempted=attempted, files_completed=completed, duration_ms=(time.monotonic() - t0) * 1000)
                raise
            status = "FAILED"
            err_msg = type(exc).__name__
        _record_engine(eng_name, status=status, observations=inv_obs, files_attempted=attempted, files_completed=completed, duration_ms=(time.monotonic() - t0) * 1000, error=err_msg)

    # 4. COMPOSITIONAL_CAUSAL_ENGINE (causal_root_cause + state-machine + WP/nonlinear)
    from app.agent_runtime.semantic_core import summarize_module

    accumulated_py_summaries: dict[str, Any] = {
        p: summarize_module(p, mod) for p, mod in py_modules.items()
    }
    eng_name = "COMPOSITIONAL_CAUSAL_ENGINE"
    if eng_name not in active_engine_set:
        _record_engine(eng_name, status="NOT_SCHEDULED", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    elif not py_modules:
        _record_engine(eng_name, status="NOT_APPLICABLE", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    elif time.monotonic() >= deadline:
        _record_engine(eng_name, status="BUDGET_EXHAUSTED", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    else:
        t0 = time.monotonic()
        # Reserve fair headroom for downstream engines (cross-language, domain, security flows)
        # so expensive compositional/WP passes never starve later engines.
        rem_total = max(0.25, deadline - t0)
        downstream_reserve = min(3.5, rem_total * 0.35)
        comp_dl = t0 + max(0.25, rem_total - downstream_reserve)
        obs = 0
        status = "COMPLETED"
        err_msg = None
        try:
            check_stop_requested()
            ws_exps = analyze_workspace_causality(py_modules, deadline=comp_dl)
            obs = _admit_explanations(ws_exps, eng_name)
            deeply_analyzed_files_set.update(py_modules.keys())
            if time.monotonic() >= comp_dl:
                status = "PARTIAL"
        except Exception as exc:
            if type(exc).__name__ in {"CancelledError", "ExecutionStopRequested"}:
                _record_engine(eng_name, status="CANCELLED", observations=obs, files_attempted=len(py_modules), files_completed=0, duration_ms=(time.monotonic() - t0) * 1000)
                raise
            status = "FAILED"
            err_msg = type(exc).__name__
        _record_engine(eng_name, status=status, observations=obs, files_attempted=len(py_modules), files_completed=len(py_modules) if status in {"COMPLETED", "PARTIAL"} else 0, duration_ms=(time.monotonic() - t0) * 1000, error=err_msg)

    # 4b. JS_TS_COMPOSITIONAL_ENGINE (standalone JS/TS operational & compositional analysis)
    eng_name = "JS_TS_COMPOSITIONAL_ENGINE"
    if eng_name not in active_engine_set:
        _record_engine(eng_name, status="NOT_SCHEDULED", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    elif not js_sources:
        _record_engine(eng_name, status="NOT_APPLICABLE", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    elif time.monotonic() >= deadline:
        _record_engine(eng_name, status="BUDGET_EXHAUSTED", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    else:
        t0 = time.monotonic()
        js_dl = _engine_deadline(4)
        obs = 0
        status = "COMPLETED"
        err_msg = None
        try:
            from app.agent_runtime.js_compositional import analyze_js_workspace_causality

            check_stop_requested()
            js_exps = analyze_js_workspace_causality(js_sources, deadline=js_dl)
            obs = _admit_explanations(js_exps, eng_name)
            deeply_analyzed_files_set.update(js_sources.keys())
            if time.monotonic() >= js_dl:
                status = "PARTIAL"
        except Exception as exc:
            if type(exc).__name__ in {"CancelledError", "ExecutionStopRequested"}:
                _record_engine(eng_name, status="CANCELLED", observations=obs, files_attempted=len(js_sources), files_completed=0, duration_ms=(time.monotonic() - t0) * 1000)
                raise
            status = "FAILED"
            err_msg = type(exc).__name__
        _record_engine(eng_name, status=status, observations=obs, files_attempted=len(js_sources), files_completed=len(js_sources) if status in {"COMPLETED", "PARTIAL"} else 0, duration_ms=(time.monotonic() - t0) * 1000, error=err_msg)

    # 5. CROSS_LANGUAGE_CONTRACT_ENGINE (Python <-> JS/TS API contract analysis)
    eng_name = "CROSS_LANGUAGE_CONTRACT_ENGINE"
    if eng_name not in active_engine_set:
        _record_engine(eng_name, status="NOT_SCHEDULED", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    elif not (py_modules and js_sources):
        _record_engine(eng_name, status="NOT_APPLICABLE", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    elif time.monotonic() >= deadline:
        _record_engine(eng_name, status="BUDGET_EXHAUSTED", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    else:
        t0 = time.monotonic()
        obs = 0
        status = "COMPLETED"
        err_msg = None
        total_pair_files = len(py_modules) + len(js_sources)
        try:
            check_stop_requested()
            cross_exps, _ = analyze_cross_language_contracts(py_modules, js_sources)
            obs = _admit_explanations(cross_exps, eng_name)
            deeply_analyzed_files_set.update(js_sources.keys())
        except Exception as exc:
            if type(exc).__name__ in {"CancelledError", "ExecutionStopRequested"}:
                _record_engine(eng_name, status="CANCELLED", observations=obs, files_attempted=total_pair_files, files_completed=0, duration_ms=(time.monotonic() - t0) * 1000)
                raise
            status = "FAILED"
            err_msg = type(exc).__name__
        _record_engine(eng_name, status=status, observations=obs, files_attempted=total_pair_files, files_completed=total_pair_files if status == "COMPLETED" else 0, duration_ms=(time.monotonic() - t0) * 1000, error=err_msg)

    # 6. DOMAIN_CONTRACT_ENGINE (fallback/enum divergence, silent invalid drops, unit mismatches)
    eng_name = "DOMAIN_CONTRACT_ENGINE"
    if eng_name not in active_engine_set:
        _record_engine(eng_name, status="NOT_SCHEDULED", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    elif not (py_modules or js_sources):
        _record_engine(eng_name, status="NOT_APPLICABLE", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    elif time.monotonic() >= deadline:
        _record_engine(eng_name, status="BUDGET_EXHAUSTED", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    else:
        t0 = time.monotonic()
        obs = 0
        status = "COMPLETED"
        err_msg = None
        total_dom_files = len(py_modules) + len(js_sources)
        try:
            check_stop_requested()
            dom_exps = [
                *analyze_fallback_and_enum_contracts(py_modules, js_sources),
                *detect_silent_invalid_input_drops(py_modules, js_sources),
                *(detect_unit_representation_mismatches(py_modules) if py_modules else ()),
            ]
            obs = _admit_explanations(dom_exps, eng_name)
            deeply_analyzed_files_set.update(js_sources.keys())
        except Exception as exc:
            if type(exc).__name__ in {"CancelledError", "ExecutionStopRequested"}:
                _record_engine(eng_name, status="CANCELLED", observations=obs, files_attempted=total_dom_files, files_completed=0, duration_ms=(time.monotonic() - t0) * 1000)
                raise
            status = "FAILED"
            err_msg = type(exc).__name__
        _record_engine(eng_name, status=status, observations=obs, files_attempted=total_dom_files, files_completed=total_dom_files if status == "COMPLETED" else 0, duration_ms=(time.monotonic() - t0) * 1000, error=err_msg)

    # 6b. EXTERNAL_CONTRACT_ENGINE (RFC protocol headers, prototype/DAG serialization, PEP-544 Protocol proxies)
    eng_name = "EXTERNAL_CONTRACT_ENGINE"
    if eng_name not in active_engine_set:
        _record_engine(eng_name, status="NOT_SCHEDULED", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    elif not (py_modules or js_sources):
        _record_engine(eng_name, status="NOT_APPLICABLE", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    elif time.monotonic() >= deadline:
        _record_engine(eng_name, status="BUDGET_EXHAUSTED", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    else:
        t0 = time.monotonic()
        ext_dl = _engine_deadline(2)
        obs = 0
        status = "COMPLETED"
        err_msg = None
        total_ext_files = len(py_modules) + len(js_sources)
        try:
            check_stop_requested()
            py_raw_map = {p: r for p, (_, r) in py_sources_meta.items()}
            ext_exps = analyze_external_contracts(
                py_modules, js_sources, py_raw_sources=py_raw_map, deadline=ext_dl,
            )
            obs = _admit_explanations(ext_exps, eng_name)
            deeply_analyzed_files_set.update(py_modules.keys())
            deeply_analyzed_files_set.update(js_sources.keys())
            if time.monotonic() >= ext_dl:
                status = "PARTIAL"
        except Exception as exc:
            if type(exc).__name__ in {"CancelledError", "ExecutionStopRequested"}:
                _record_engine(eng_name, status="CANCELLED", observations=obs, files_attempted=total_ext_files, files_completed=0, duration_ms=(time.monotonic() - t0) * 1000)
                raise
            status = "FAILED"
            err_msg = type(exc).__name__
        _record_engine(eng_name, status=status, observations=obs, files_attempted=total_ext_files, files_completed=total_ext_files if status in {"COMPLETED", "PARTIAL"} else 0, duration_ms=(time.monotonic() - t0) * 1000, error=err_msg)

    # 7. SEMANTIC_SECURITY_FLOW_ENGINE (app.semantics) — real CodeChunk projection + fail-closed admission!
    eng_name = "SEMANTIC_SECURITY_FLOW_ENGINE"
    if eng_name not in active_engine_set:
        _record_engine(eng_name, status="NOT_SCHEDULED", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    elif not (py_sources_meta or js_sources):
        _record_engine(eng_name, status="NOT_APPLICABLE", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    elif time.monotonic() >= deadline:
        _record_engine(eng_name, status="BUDGET_EXHAUSTED", observations=0, files_attempted=0, files_completed=0, duration_ms=0.0)
    else:
        t0 = time.monotonic()
        status = "COMPLETED"
        err_msg = None
        flow_files_attempted = 0
        flow_files_completed = 0
        try:
            from app.indexing.schemas import ChunkSymbolKind, CodeChunk, content_hash as chunk_content_hash

            check_stop_requested()
            chunks: list[CodeChunk] = []
            # Project attested Python functions/files & JS/TS files into bounded CodeChunks
            for p_path, (p_ref, p_raw) in py_sources_meta.items():
                flow_files_attempted += 1
                p_text = p_raw.decode("utf-8", errors="replace")
                p_lines = p_text.splitlines()
                p_tree = py_modules.get(p_path)
                fn_added = False
                if p_tree is not None:
                    for node in ast.walk(p_tree):
                        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                            sl = max(1, int(getattr(node, "lineno", 1)))
                            el = max(sl, int(getattr(node, "end_lineno", sl) or sl))
                            snippet = "\n".join(p_lines[sl - 1:el])
                            if not snippet.strip():
                                continue
                            chunks.append(CodeChunk(
                                chunk_id=f"{p_path}:{node.name}:{sl}:{el}",
                                commit_sha=revision,
                                file_path=p_path,
                                language="python",
                                symbol=node.name,
                                symbol_kind=ChunkSymbolKind.FUNCTION,
                                start_line=sl,
                                end_line=el,
                                content=snippet,
                                content_hash=chunk_content_hash(snippet),
                            ))
                            fn_added = True
                            if len(chunks) >= 256:
                                break
                if not fn_added and p_text.strip() and len(chunks) < 256:
                    chunks.append(CodeChunk(
                        chunk_id=f"{p_path}:file:1:{p_ref.end}",
                        commit_sha=revision,
                        file_path=p_path,
                        language="python",
                        symbol=p_path.rsplit("/", 1)[-1],
                        symbol_kind=ChunkSymbolKind.FILE,
                        start_line=1,
                        end_line=max(1, p_ref.end),
                        content=p_text[:32768],
                        content_hash=chunk_content_hash(p_text[:32768]),
                    ))
                flow_files_completed += 1
                if len(chunks) >= 256:
                    break
            for j_path, (j_lang, j_raw) in js_sources.items():
                if len(chunks) >= 256:
                    break
                flow_files_attempted += 1
                j_ref = js_refs[j_path]
                j_text = j_raw.decode("utf-8", errors="replace")
                if j_text.strip():
                    chunks.append(CodeChunk(
                        chunk_id=f"{j_path}:file:1:{j_ref.end}",
                        commit_sha=revision,
                        file_path=j_path,
                        language=j_lang,
                        symbol=j_path.rsplit("/", 1)[-1],
                        symbol_kind=ChunkSymbolKind.FILE,
                        start_line=1,
                        end_line=max(1, j_ref.end),
                        content=j_text[:32768],
                        content_hash=chunk_content_hash(j_text[:32768]),
                    ))
                flow_files_completed += 1

            sem_program = build_semantic_program(manifest, chunks)
            flows = analyze_security_flows(sem_program, limits=FlowLimits())
            for fl in flows[:24]:
                src_obj = getattr(fl, "source", None)
                sink_obj = getattr(fl, "sink", None)
                sink_file = str(getattr(sink_obj, "file_path", "") or "").replace("\\", "/")
                sink_line = getattr(sink_obj, "start_line", None)
                src_file = str(getattr(src_obj, "file_path", "") or "").replace("\\", "/")
                src_line = getattr(src_obj, "start_line", None)
                sink_kind = str(getattr(sink_obj, "sink_kind", "") or "SECURITY_SINK")
                src_kind = str(getattr(src_obj, "source_kind", "") or "UNTRUSTED_SOURCE")
                sanitized = bool(getattr(fl, "sanitizers", None))
                if not sink_file or not isinstance(sink_line, int) or sink_line < 1:
                    continue
                if sink_file in raw_by_path:
                    _, raw_sink, sink_ref = raw_by_path[sink_file]
                else:
                    cand_sink = (root / sink_file).resolve()
                    if not cand_sink.is_relative_to(root) or not cand_sink.is_file():
                        continue
                    try:
                        raw_sink = cand_sink.read_bytes()
                    except OSError:
                        continue
                    s_blob = hashlib.sha1(b"blob " + str(len(raw_sink)).encode() + b"\0" + raw_sink).hexdigest()
                    s_sha = hashlib.sha256(raw_sink).hexdigest()
                    sink_ref = SourceReference(
                        path=sink_file, language="unknown", start=1,
                        end=max(1, len(raw_sink.decode("utf-8", errors="replace").splitlines())),
                        blob=s_blob, sha256=s_sha, projection="scan-semantic-flow",
                    )
                dec = admit_causal_conclusion(
                    code=f"SEMANTIC_FLOW_{sink_kind.upper()}",
                    revision=revision,
                    expected_revision=revision,
                    path=sink_file,
                    start_line=sink_line,
                    end_line=sink_line,
                    symbol=sink_file,
                    blob=sink_ref.blob,
                    sha256=sink_ref.sha256,
                    source_bytes=raw_sink,
                    repository_url=repo_url,
                    expected_repository_url=repo_url,
                    tenant_id=tenant_id,
                    expected_tenant_id=tenant_id,
                    semantic_outcome="FLOW_OBSERVED",
                    behavioral_obligation=f"Untrusted flow from {src_kind} must be sanitized before reaching {sink_kind}.",
                    triggering_state={"source_kind": src_kind, "source_file": src_file, "source_line": src_line, "sink_kind": sink_kind},
                    baseline_failed=not sanitized,
                    verification_tier="STATIC_STRUCTURAL_OBSERVATION",
                    replay_executed=False,
                    claimed_state="CONDITIONAL",
                    disproved_sites=disproved_sites,
                    remaining_assumptions=("Bounded interprocedural taint/security flow analysis over manifest scope.",),
                )
                if not dec.admitted:
                    continue
                semantic_flows.append({
                    "source_kind": src_kind,
                    "sink_kind": sink_kind,
                    "source_file": src_file,
                    "source_line": src_line,
                    "sink_file": sink_file,
                    "sink_line": sink_line,
                    "sink_name": str(getattr(sink_obj, "name", "") or ""),
                    "certainty": str(getattr(fl, "certainty", "")),
                    "sanitized": sanitized,
                    "evidence_class": dec.evidence_class.value,
                    "content_verified": dec.content_verified,
                })
        except Exception as exc:
            if type(exc).__name__ in {"CancelledError", "ExecutionStopRequested"}:
                _record_engine(eng_name, status="CANCELLED", observations=len(semantic_flows), files_attempted=flow_files_attempted, files_completed=flow_files_completed, duration_ms=(time.monotonic() - t0) * 1000)
                raise
            status = "FAILED"
            err_msg = type(exc).__name__
        _record_engine(eng_name, status=status, observations=len(semantic_flows), files_attempted=flow_files_attempted, files_completed=flow_files_completed, duration_ms=(time.monotonic() - t0) * 1000, error=err_msg)

    # 8. Adaptive Multi-Wave Budget-Bounded Refinement (Section 13 / W32):
    # When Wave 1 finishes cleanly (no FAILED/CANCELLED engines) well within the SAME
    # wall-clock budget and pending eligible files remain under a realistic wave size,
    # analyze up to 2 additional ranked waves (<= 3 * max_files total) without increasing
    # max_seconds or memory bounds. Small explicit file caps (<24) stay strictly bounded.
    waves_executed = 1
    wave1_had_error = any(
        es["status"] in {"FAILED", "CANCELLED"} for es in engine_statuses.values()
    )
    max_total_wave_files = max_files * 3 if (max_files >= 24 and not wave1_had_error) else max_files
    while (
        waves_executed < 3
        and not wave1_had_error
        and len(selected_paths) < min(len(raw_by_path), max_total_wave_files)
        and (deadline - time.monotonic()) > max(1.5, max_seconds * 0.25)
    ):
        check_stop_requested()
        wave_paths: list[str] = []
        for summ in ranked_summaries:
            if len(wave_paths) >= max_files or len(selected_paths) + len(wave_paths) >= max_total_wave_files:
                break
            if summ.path not in selected_set and summ.path in raw_by_path:
                selected_set.add(summ.path)
                wave_paths.append(summ.path)
            for partner in sorted(cross_partners.get(summ.path, ())):
                if len(wave_paths) >= max_files or len(selected_paths) + len(wave_paths) >= max_total_wave_files:
                    break
                if partner not in selected_set and partner in raw_by_path:
                    selected_set.add(partner)
                    wave_paths.append(partner)
        if not wave_paths:
            break
        waves_executed += 1
        selected_paths.extend(wave_paths)
        w_py_mods: dict[str, ast.Module] = {}
        w_py_meta: dict[str, tuple[SourceReference, bytes]] = {}
        w_js_sources: dict[str, tuple[str, bytes]] = {}
        for np in wave_paths:
            lang, raw, sref = raw_by_path[np]
            workspace_sources[np] = raw
            known_paths.add(np)
            if lang == "python":
                try:
                    mod_ast = ast.parse(raw.decode("utf-8"))
                    w_py_mods[np] = mod_ast
                    w_py_meta[np] = (sref, raw)
                    py_modules[np] = mod_ast
                    py_sources_meta[np] = (sref, raw)
                    parsed_files += 1
                except (SyntaxError, UnicodeDecodeError, RecursionError):
                    failed_files += 1
            else:
                w_js_sources[np] = (lang, raw)
                js_sources[np] = (lang, raw)
                js_refs[np] = sref
                parsed_files += 1
        wave_dl = min(deadline - 0.5, time.monotonic() + max(1.0, (deadline - time.monotonic()) * 0.6))
        if w_py_mods and "COMPOSITIONAL_CAUSAL_ENGINE" in active_engine_set and time.monotonic() < wave_dl:
            try:
                w_exps = analyze_workspace_causality(w_py_mods, deadline=wave_dl, imported_summaries=accumulated_py_summaries)
                for wp_p, wp_mod in w_py_mods.items():
                    accumulated_py_summaries[wp_p] = summarize_module(wp_p, wp_mod)
                w_obs = _admit_explanations(w_exps, "COMPOSITIONAL_CAUSAL_ENGINE")
                deeply_analyzed_files_set.update(w_py_mods.keys())
                es = engine_statuses.get("COMPOSITIONAL_CAUSAL_ENGINE")
                if es:
                    es["observations"] += w_obs
                    es["files_attempted"] += len(w_py_mods)
                    es["files_completed"] += len(w_py_mods)
                    engines_executed["COMPOSITIONAL_CAUSAL_ENGINE"] = es["observations"]
            except Exception:
                pass
        if w_js_sources and "JS_TS_COMPOSITIONAL_ENGINE" in active_engine_set and time.monotonic() < wave_dl:
            try:
                from app.agent_runtime.js_compositional import analyze_js_workspace_causality

                w_jexps = analyze_js_workspace_causality(w_js_sources, deadline=wave_dl)
                w_jobs = _admit_explanations(w_jexps, "JS_TS_COMPOSITIONAL_ENGINE")
                deeply_analyzed_files_set.update(w_js_sources.keys())
                es = engine_statuses.get("JS_TS_COMPOSITIONAL_ENGINE")
                if es:
                    es["observations"] += w_jobs
                    es["files_attempted"] += len(w_js_sources)
                    es["files_completed"] += len(w_js_sources)
                    engines_executed["JS_TS_COMPOSITIONAL_ENGINE"] = es["observations"]
            except Exception:
                pass
        if (w_py_mods or w_js_sources) and "EXTERNAL_CONTRACT_ENGINE" in active_engine_set and time.monotonic() < wave_dl:
            try:
                w_py_raw = {p: r for p, (_, r) in w_py_meta.items()}
                w_eexps = analyze_external_contracts(
                    w_py_mods, w_js_sources, py_raw_sources=w_py_raw, deadline=wave_dl,
                )
                w_eobs = _admit_explanations(w_eexps, "EXTERNAL_CONTRACT_ENGINE")
                deeply_analyzed_files_set.update(w_py_mods.keys())
                deeply_analyzed_files_set.update(w_js_sources.keys())
                es = engine_statuses.get("EXTERNAL_CONTRACT_ENGINE")
                if es:
                    es["observations"] += w_eobs
                    es["files_attempted"] += len(w_py_mods) + len(w_js_sources)
                    es["files_completed"] += len(w_py_mods) + len(w_js_sources)
                    engines_executed["EXTERNAL_CONTRACT_ENGINE"] = es["observations"]
            except Exception:
                pass

    # Real semantic completeness metrics (NEVER conflated with scan lifecycle COMPLETED!)
    deeply_analyzed_count = len(deeply_analyzed_files_set)
    pending_files = max(0, eligible_source_files - deeply_analyzed_count - failed_files)
    any_engine_incomplete = any(
        es["status"] in {"PARTIAL", "FAILED", "BUDGET_EXHAUSTED", "CANCELLED"}
        for es in engine_statuses.values()
    )
    if eligible_source_files == 0:
        completeness_status = "NOT_APPLICABLE"
        cov_ratio: float | None = None
    elif pending_files == 0 and failed_files == 0 and not any_engine_incomplete and not getattr(manifest, "truncated", False):
        completeness_status = "COMPLETE"
        cov_ratio = 1.0
    elif deeply_analyzed_count > 0:
        completeness_status = "PARTIAL"
        cov_ratio = round(deeply_analyzed_count / eligible_source_files, 4)
    else:
        completeness_status = "LIMITED"
        cov_ratio = 0.0

    semantic_coverage = {
        "eligible_source_files": eligible_source_files,
        "screened_files": len(summaries),
        "parsed_files": parsed_files,
        "modeled_files": len(py_modules) + len(js_sources),
        "deeply_analyzed_files": deeply_analyzed_count,
        "verified_files": len(verified_files_set),
        "unsupported_files": unsupported_files,
        "failed_files": failed_files,
        "pending_files": pending_files,
        "semantic_coverage_ratio": cov_ratio,
        "semantic_completeness_status": completeness_status,
        "cross_partner_links": sum(len(v) for v in cross_partners.values()),
        "waves_executed": waves_executed,
        "shared_module_summaries": len(accumulated_py_summaries),
    }

    total_ms = round((time.monotonic() - started_all) * 1000, 2)
    return {
        "revision": revision,
        "repository_url": repo_url,
        "files_screened": len(summaries),
        "files_analyzed": len(selected_paths),
        "engines_executed": engines_executed,
        "engine_statuses": engine_statuses,
        "engine_timings_ms": engine_timings_ms,
        "semantic_coverage": semantic_coverage,
        "total_duration_ms": total_ms,
        "admitted_conclusions": admitted_conclusions[:48],
        "verified_contract_proofs": verified_contract_proofs[:32],
        "disprovals": disprovals_list[:48],
        "semantic_flows": semantic_flows[:24],
        "disproved_sites_count": len(disproved_sites),
        "limitations": list(dict.fromkeys(limitations)),
        "llm_used": False,
    }


__all__ = ["analyze_core_repository", "build_scan_causal_intelligence"]
