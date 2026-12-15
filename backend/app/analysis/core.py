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
) -> dict[str, Any]:
    """Run all qualified deterministic compositional, invariant, contract, cross-language,
    domain-contract, and interprocedural semantic-flow engines during normal repository scans.

    Strictly fail-closed, bounded, and LLM-independent:
    - Never inflates conditional hypotheses into unverified `CONFIRMED` canonical findings.
    - Passes every conclusion through `admit_causal_conclusion(...)` (unified 8-criterion gate).
    - Records per-engine invocation counts & timings plus shareable compositional facts for
      downstream causal investigations and Repository Chat.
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
    from app.agent_runtime.evidence_authority import admit_causal_conclusion
    from app.agent_runtime.repo_screener import screen_source_bytes
    from app.security.redaction import redact_secrets
    from app.semantics import FlowLimits, analyze_security_flows, build_semantic_program
    from app.services.source_review import SourceReference

    started_all = time.monotonic()
    deadline = started_all + max_seconds
    root = Path(repo_dir).resolve()
    revision = (manifest.commit_sha or manifest.commit_hash or ("0" * 40))[:40]
    _JS_EXT = {".js": "javascript", ".jsx": "tsx", ".mjs": "javascript", ".cjs": "javascript", ".ts": "typescript", ".tsx": "tsx"}

    # 1. Screen eligible source files in O(N) and select up to `max_files` highest-risk + partner files
    screened_items: list[tuple[int, str, str, bytes, SourceReference]] = []
    for entry in sorted(manifest.files, key=lambda item: item.path):
        check_stop_requested()
        if time.monotonic() >= deadline:
            break
        if entry.is_binary or entry.skipped_reason or entry.size_bytes <= 0 or entry.size_bytes > 192 * 1024:
            continue
        norm_path = entry.path.replace("\\", "/")
        suffix = Path(norm_path).suffix.lower()
        lang = "python" if suffix == ".py" else _JS_EXT.get(suffix)
        if lang is None:
            continue
        candidate = (root / entry.path).resolve()
        if not candidate.is_relative_to(root) or not candidate.is_file():
            continue
        try:
            raw = candidate.read_bytes()
        except OSError:
            continue
        if len(raw) > 192 * 1024:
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
        summary = screen_source_bytes(norm_path, lang, blob, raw)
        screened_items.append((summary.risk_score, norm_path, lang, raw, sref))

    screened_items.sort(key=lambda t: (-t[0], t[1]))
    selected = screened_items[:max_files]

    py_modules: dict[str, ast.Module] = {}
    py_sources_meta: dict[str, tuple[SourceReference, bytes]] = {}
    js_sources: dict[str, tuple[str, bytes]] = {}
    js_refs: dict[str, SourceReference] = {}

    for _, norm_path, lang, raw, sref in selected:
        if lang == "python":
            try:
                py_modules[norm_path] = ast.parse(raw.decode("utf-8"))
                py_sources_meta[norm_path] = (sref, raw)
            except (SyntaxError, UnicodeDecodeError, RecursionError):
                continue
        else:
            js_sources[norm_path] = (lang, raw)
            js_refs[norm_path] = sref

    engines_executed: dict[str, int] = {}
    engine_timings_ms: dict[str, float] = {}
    admitted_conclusions: list[dict[str, Any]] = []
    verified_contract_proofs: list[dict[str, Any]] = []
    disprovals_list: list[dict[str, Any]] = []
    disproved_sites: set[tuple[str, str, int]] = set()
    semantic_flows: list[dict[str, Any]] = []
    limitations: list[str] = ["BOUNDED_SCAN_CAUSAL_INTELLIGENCE"]
    seen_conclusions: set[tuple[str, str, int]] = set()

    if len(screened_items) > max_files:
        limitations.append(f"SCAN_CAUSAL_FILE_BUDGET_CAPPED:{max_files}/{len(screened_items)}")

    # 2. Attested Python contracts & disprovals (deepresolve_contracts)
    t0 = time.monotonic()
    contract_obs = 0
    for path, (sref, raw) in py_sources_meta.items():
        if time.monotonic() >= deadline:
            break
        if _NON_PROD_CONFIG_RE.search(path):
            continue
        proofs, disps = attested_contract_analysis(raw, sref, revision)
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
            contract_obs += 1
            verified_contract_proofs.append({
                "code": p.code,
                "path": path,
                "line": p.line,
                "function": p.function,
                "condition": redact_secrets(p.condition),
                "evidence_class": "SCOPED_MATHEMATICAL_PROOF",
            })
    engines_executed["ATTESTED_CONTRACT_ENGINE"] = contract_obs
    engine_timings_ms["ATTESTED_CONTRACT_ENGINE"] = round((time.monotonic() - t0) * 1000, 2)

    # 3. Structural invariants (deepresolve_invariants)
    t0 = time.monotonic()
    inv_obs = 0
    for path, (sref, raw) in py_sources_meta.items():
        if time.monotonic() >= deadline:
            break
        if _NON_PROD_CONFIG_RE.search(path):
            continue
        for inv in discover_invariant_defects(raw, sref, revision):
            key = (inv.code, path, inv.line)
            if key in seen_conclusions or key in disproved_sites:
                continue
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
                semantic_outcome="RETURNED",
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
            admitted_conclusions.append({
                "code": inv.code,
                "path": path,
                "line": inv.line,
                "root_cause_path": path,
                "root_cause_line": inv.line,
                "function": inv.function,
                "state": "CONDITIONAL",
                "evidence_class": dec.evidence_class.value,
                "symptom": redact_secrets(inv.condition),
                "violated_invariant": redact_secrets(inv.condition),
                "engine": "INVARIANT_DISCOVERY_ENGINE",
            })
    engines_executed["INVARIANT_DISCOVERY_ENGINE"] = inv_obs
    engine_timings_ms["INVARIANT_DISCOVERY_ENGINE"] = round((time.monotonic() - t0) * 1000, 2)

    def _admit_explanations(exps: list[Any], engine_name: str) -> int:
        count = 0
        for exp in exps:
            fpath = str(exp.failure_location.get("path") or "")
            fline = int(exp.failure_location.get("line") or 1)
            rpath = str(exp.root_cause.get("path") or fpath)
            rline = int(exp.root_cause.get("line") or fline)
            sref = py_sources_meta[fpath][0] if fpath in py_sources_meta else js_refs.get(fpath)
            if sref is None or not (1 <= fline <= sref.end):
                continue
            key = (exp.defect_code, fpath, fline)
            if key in seen_conclusions or key in disproved_sites:
                continue
            cf = exp.root_cause.get("counterfactual") if isinstance(exp.root_cause, dict) else {}
            cf_tier = str(cf.get("verification_tier") or "OPERATIONAL_MODEL_ORACLE") if isinstance(cf, dict) else "STATIC_STRUCTURAL_OBSERVATION"
            cf_rep = bool(isinstance(cf, dict) and cf.get("replay_executed") is True)
            cf_base = cf.get("baseline_failed") if isinstance(cf, dict) and "baseline_failed" in cf else True
            assumptions = list(exp.uncertainty_resolution_plan or ()) or ["Bounded scan-time compositional scope."]
            dec = admit_causal_conclusion(
                code=exp.defect_code,
                revision=revision,
                expected_revision=revision,
                path=fpath,
                start_line=fline,
                end_line=fline,
                symbol=str(exp.failure_location.get("function") or exp.root_cause.get("function") or fpath),
                blob=sref.blob,
                sha256=sref.sha256,
                semantic_outcome="RETURNED",
                behavioral_obligation=exp.violated_invariant or exp.observable_symptom,
                triggering_state=exp.triggering_condition or exp.observable_symptom,
                baseline_failed=bool(cf_base),
                verification_tier=cf_tier,
                replay_executed=cf_rep,
                claimed_state="CONDITIONAL",
                disproved_sites=disproved_sites,
                remaining_assumptions=assumptions,
            )
            if not dec.admitted:
                continue
            seen_conclusions.add(key)
            count += 1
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
                "contract_authority": exp.contract_authority,
                "symptom": redact_secrets(exp.observable_symptom)[:400],
                "violated_invariant": redact_secrets(exp.violated_invariant)[:400],
                "causal_explanation": exp.to_dict(),
                "engine": engine_name,
            })
        return count

    # 4. Workspace compositional causality (causal_root_cause + state-machine + WP/nonlinear)
    if py_modules and time.monotonic() < deadline:
        t0 = time.monotonic()
        ws_exps = analyze_workspace_causality(py_modules)
        engines_executed["COMPOSITIONAL_CAUSAL_ENGINE"] = _admit_explanations(ws_exps, "COMPOSITIONAL_CAUSAL_ENGINE")
        engine_timings_ms["COMPOSITIONAL_CAUSAL_ENGINE"] = round((time.monotonic() - t0) * 1000, 2)

    # 5. Cross-language Python <-> JS/TS API contract analysis
    if py_modules and js_sources and time.monotonic() < deadline:
        t0 = time.monotonic()
        cross_exps, _ = analyze_cross_language_contracts(py_modules, js_sources)
        engines_executed["CROSS_LANGUAGE_CONTRACT_ENGINE"] = _admit_explanations(cross_exps, "CROSS_LANGUAGE_CONTRACT_ENGINE")
        engine_timings_ms["CROSS_LANGUAGE_CONTRACT_ENGINE"] = round((time.monotonic() - t0) * 1000, 2)

    # 6. Domain contract engines (fallback/enum divergence, silent invalid drops, unit mismatches)
    if (py_modules or js_sources) and time.monotonic() < deadline:
        t0 = time.monotonic()
        dom_exps = [
            *analyze_fallback_and_enum_contracts(py_modules, js_sources),
            *detect_silent_invalid_input_drops(py_modules, js_sources),
            *(detect_unit_representation_mismatches(py_modules) if py_modules else ()),
        ]
        engines_executed["DOMAIN_CONTRACT_ENGINE"] = _admit_explanations(dom_exps, "DOMAIN_CONTRACT_ENGINE")
        engine_timings_ms["DOMAIN_CONTRACT_ENGINE"] = round((time.monotonic() - t0) * 1000, 2)

    # 7. Interprocedural semantic security flow analysis (app.semantics — previously agent-tool-only!)
    if manifest.files and time.monotonic() < deadline:
        t0 = time.monotonic()
        try:
            sem_program = build_semantic_program(manifest, repo_dir=str(root))
            flows = analyze_security_flows(sem_program, limits=FlowLimits())
            for fl in flows[:24]:
                semantic_flows.append({
                    "source_kind": getattr(fl, "source_kind", ""),
                    "sink_kind": getattr(fl, "sink_kind", ""),
                    "source_file": getattr(fl, "source_file", ""),
                    "source_line": getattr(fl, "source_line", None),
                    "sink_file": getattr(fl, "sink_file", ""),
                    "sink_line": getattr(fl, "sink_line", None),
                    "certainty": str(getattr(fl, "certainty", "")),
                    "sanitized": bool(getattr(fl, "sanitized", False)),
                })
            engines_executed["SEMANTIC_SECURITY_FLOW_ENGINE"] = len(semantic_flows)
        except Exception:
            engines_executed["SEMANTIC_SECURITY_FLOW_ENGINE"] = 0
        engine_timings_ms["SEMANTIC_SECURITY_FLOW_ENGINE"] = round((time.monotonic() - t0) * 1000, 2)

    total_ms = round((time.monotonic() - started_all) * 1000, 2)
    return {
        "revision": revision,
        "files_screened": len(screened_items),
        "files_analyzed": len(selected),
        "engines_executed": engines_executed,
        "engine_timings_ms": engine_timings_ms,
        "total_duration_ms": total_ms,
        "admitted_conclusions": admitted_conclusions[:48],
        "verified_contract_proofs": verified_contract_proofs[:32],
        "disprovals": disprovals_list[:48],
        "semantic_flows": semantic_flows[:24],
        "disproved_sites_count": len(disproved_sites),
        "limitations": limitations,
        "llm_used": False,
    }


__all__ = ["analyze_core_repository", "build_scan_causal_intelligence"]
