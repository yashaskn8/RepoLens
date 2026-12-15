"""RepoLens-owned deterministic security checks that require no external binary."""

from __future__ import annotations

import ast
import hashlib
import re
from pathlib import Path

from app.agent_runtime.semantic_core import detect_python_resource_and_finally_defects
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
                    if not is_test_file:
                        for defect in detect_python_resource_and_finally_defects(path, tree):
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
                                        file_path=path,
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


__all__ = ["analyze_core_repository"]
